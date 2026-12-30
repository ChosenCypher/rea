import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public final class ReaGhidraPrepareRaw extends GhidraScript {
    private static final int MAX_REGIONS = 64;
    private static final int MAX_PLAN_BYTES = 16 + MAX_REGIONS * 160;

    private record RegionSpec(
        String name,
        String kind,
        long address,
        long size,
        long fileOffset,
        boolean readable,
        boolean writable,
        boolean executable,
        boolean isVolatile,
        String isaMode
    ) {}

    @Override
    public void run() throws Exception {
        String[] arguments = getScriptArgs();
        if (arguments.length != 4 && arguments.length != 5) {
            throw new IllegalArgumentException(
                "Raw binary preparation requires the committed language, load base, entry, entry context, and optional region plan"
            );
        }
        String expectedLanguage = arguments[0];
        String baseHex = arguments[1];
        String entryHex = arguments[2];
        String entryContext = arguments[3];
        String regionPlanArg = arguments.length == 5 ? arguments[4] : null;
        if (!currentProgram.getLanguageID().getIdAsString().equals(expectedLanguage) ||
            !currentProgram.getExecutableFormat().equals("Raw Binary")) {
            throw new IllegalArgumentException(
                "Raw binary preparation requires the committed language and BinaryLoader import"
            );
        }
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        Address base = space.getAddress(baseHex);
        Address entry = space.getAddress(entryHex);
        Memory memory = currentProgram.getMemory();
        MemoryBlock block = base == null ? null : memory.getBlock(base);
        boolean fileStart = false;
        if (block != null) {
            for (MemoryBlockSourceInfo source : block.getSourceInfos()) {
                if (source.getFileBytes().isPresent() && source.getFileBytesOffset() == 0 &&
                    base.equals(source.getMinAddress())) {
                    fileStart = true;
                    break;
                }
            }
        }
        if (!fileStart) {
            throw new IllegalArgumentException(
                "Raw binary import must map file offset 0 at the committed load base"
            );
        }
        boolean setContext = entryContext.startsWith("set:");
        String contextSpec = setContext ? entryContext.substring(4) : entryContext;
        Register contextRegister = null;
        BigInteger expectedContext = null;
        if (!contextSpec.equals("language-default")) {
            String[] assignment = contextSpec.split("=", 2);
            if (assignment.length != 2 || !assignment[1].startsWith("0x")) {
                throw new IllegalArgumentException("Raw binary entry context must be language-default or [set:]REGISTER=0xVALUE");
            }
            contextRegister = currentProgram.getRegister(assignment[0]);
            expectedContext = new BigInteger(assignment[1].substring(2), 16);
            if (contextRegister == null) {
                throw new IllegalStateException(
                    "Raw binary entry context register " + assignment[0] + " is not defined by language " + expectedLanguage
                );
            }
            if (setContext && regionPlanArg == null) {
                currentProgram.getProgramContext().setValue(
                    contextRegister,
                    block.getStart(),
                    block.getEnd(),
                    expectedContext
                );
            }
        }
        if (regionPlanArg != null) {
            applyRegionPlan(Path.of(regionPlanArg), memory, block, space, expectedLanguage);
        }
        MemoryBlock entryBlock = entry == null ? null : memory.getBlock(entry);
        if (entry == null || entryBlock == null || !entryBlock.isInitialized()) {
            throw new IllegalArgumentException("Raw binary entry must lie inside an initialized load block");
        }
        if (contextRegister != null &&
            !expectedContext.equals(currentProgram.getProgramContext().getValue(contextRegister, entry, false))) {
            throw new IllegalStateException("Raw binary entry context " + entryContext + " is not in effect at the entry");
        }
        addEntryPoint(entry);
        if (!disassemble(entry) || createFunction(entry, "entry") == null) {
            throw new IllegalStateException("Raw binary entry cannot be decoded as a function");
        }
        currentProgram.getOptions(Program.PROGRAM_INFO).setBoolean("REA raw binary prepared", true);
    }

    private void applyRegionPlan(
        Path planPath,
        Memory memory,
        MemoryBlock baseBlock,
        AddressSpace space,
        String expectedLanguage
    ) throws Exception {
        if (!Files.isRegularFile(planPath, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("Raw binary region plan is not a regular file");
        }
        if (Files.size(planPath) > MAX_PLAN_BYTES) {
            throw new IllegalArgumentException("Raw binary region plan exceeds byte bound");
        }
        List<RegionSpec> regions = new ArrayList<>();
        int expectedCount = -1;
        String baseIsaMode = "default";
        for (String line : Files.readAllLines(planPath)) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) continue;
            String[] fields = trimmed.split("\\s+");
            switch (fields[0]) {
                case "plan" -> {
                    if ((fields.length != 3 && fields.length != 4) || expectedCount >= 0 || !fields[1].equals("1")) {
                        throw new IllegalArgumentException("Malformed or duplicate raw binary region plan header");
                    }
                    expectedCount = Integer.parseInt(fields[2]);
                    if (fields.length == 4) {
                        baseIsaMode = fields[3];
                    }
                    if (expectedCount < 1 || expectedCount > MAX_REGIONS) {
                        throw new IllegalArgumentException("Raw binary region count exceeds supported bound");
                    }
                }
                case "region" -> {
                    if (fields.length != 8 || expectedCount < 0 || regions.size() >= expectedCount) {
                        throw new IllegalArgumentException("Malformed raw binary region line: " + line);
                    }
                    String perms = fields[6];
                    if (perms.length() != 4) {
                        throw new IllegalArgumentException("Malformed raw binary region permissions: " + perms);
                    }
                    String kind = fields[2];
                    long fileOffset = kind.equals("file") ? Long.decode(fields[5]) : -1L;
                    regions.add(new RegionSpec(
                        fields[1],
                        kind,
                        Long.decode(fields[3]),
                        Long.decode(fields[4]),
                        fileOffset,
                        perms.charAt(0) == 'r',
                        perms.charAt(1) == 'w',
                        perms.charAt(2) == 'x',
                        perms.charAt(3) == 'v',
                        fields[7]
                    ));
                }
                default -> throw new IllegalArgumentException("Unknown raw binary region plan line: " + line);
            }
        }
        if (expectedCount != regions.size()) {
            throw new IllegalArgumentException("Raw binary region plan is incomplete");
        }
        applyVleMode(baseBlock, baseIsaMode, expectedLanguage);
        List<FileBytes> files = memory.getAllFileBytes();
        FileBytes fileBytes = files.size() == 1 ? files.get(0) : null;
        for (RegionSpec region : regions) {
            Address start = space.getAddress(region.address());
            MemoryBlock created;
            if (region.kind().equals("uninitialized")) {
                created = memory.createUninitializedBlock(region.name(), start, region.size(), false);
            } else if (region.kind().equals("file")) {
                if (fileBytes == null || region.fileOffset() < 0 ||
                    region.fileOffset() + region.size() > fileBytes.getSize()) {
                    throw new IllegalArgumentException("Raw binary file-backed region exceeds imported file: " + region.name());
                }
                created = memory.createInitializedBlock(
                    region.name(),
                    start,
                    fileBytes,
                    region.fileOffset(),
                    region.size(),
                    false
                );
            } else {
                throw new IllegalArgumentException("Unknown raw binary region kind: " + region.kind());
            }
            created.setRead(region.readable());
            created.setWrite(region.writable());
            created.setExecute(region.executable());
            created.setVolatile(region.isVolatile());
            String effectiveIsaMode = region.isaMode().equals("default") &&
                (region.kind().equals("file") || region.executable())
                ? baseIsaMode
                : region.isaMode();
            applyVleMode(created, effectiveIsaMode, expectedLanguage);
        }
    }

    private void applyVleMode(
        MemoryBlock targetBlock,
        String isaMode,
        String expectedLanguage
    ) throws Exception {
        if (isaMode.equals("default")) return;
        Register vleRegister = currentProgram.getRegister("vle");
        if (vleRegister == null) {
            throw new IllegalStateException(
                "Raw binary isa_mode requires a vle context register not defined by language " + expectedLanguage
            );
        }
        BigInteger vleValue = switch (isaMode) {
            case "vle" -> BigInteger.ONE;
            case "booke" -> BigInteger.ZERO;
            default -> throw new IllegalArgumentException("Unsupported raw binary isa_mode: " + isaMode);
        };
        currentProgram.getProgramContext().setValue(
            vleRegister,
            targetBlock.getStart(),
            targetBlock.getEnd(),
            vleValue
        );
    }
}
