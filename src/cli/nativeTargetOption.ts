import { OPEN_BINARY_TOOL_CONTRACT } from "../contracts/openBinaryToolContract.js";
import type { CliSessionTarget } from "./contractCliDescriptionTypes.js";

const NATIVE_OPEN_HELP = {
  format:
    "Explicit interpretation: dos-com or raw-binary (headerless), or gamecube-dol (GameCube/Wii DOL, never auto-detected); omission preserves header-based detection",
  architecture:
    "Caller-supplied CPU family; required with --target-format raw-binary, must be omitted with gamecube-dol",
  entryPoint:
    "Caller-supplied code entry address (0xhex), also the load address without --base-address; required with --target-format raw-binary except ARM M-profile variants, required for PowerPC e200 variants, optional with gamecube-dol (must equal the DOL header entry)",
  baseAddress:
    "Address of raw file offset 0 (0xhex), separate from --entry-point; required with --architecture-variant",
  architectureVariant:
    "Raw image variant: ARM M-profile (armv6-m..armv8.1-m.main) or PowerPC e200 (e200-vle or e200-booke); requires matching --architecture and --base-address",
  vectorTableAddress:
    "Address of the M-profile vector table (0xhex) when --entry-point is omitted and the table is not at --base-address",
  memoryRegions:
    "JSON array of additional memory regions (SRAM, MMIO, or file-backed slices with optional vle/booke isa_mode) for PowerPC e200 raw images",
  functionBounds:
    "File of function ranges to trust over discovery, one START-END or START+SIZE per line with an optional =NAME (Kuna only)",
  functionBoundsOnly:
    "List only the functions in --function-bounds and drop every other one",
  provider:
    "Bind deep analysis to a provider ID or use deterministic auto selection",
  snapshot: "Load and update a local analysis snapshot",
} as const;

export const nativeTarget = (
  description: string,
  snapshot?: true | string,
): CliSessionTarget => ({
  description,
  open: {
    contract: OPEN_BINARY_TOOL_CONTRACT,
    fields: {
      ...(snapshot === undefined
        ? {}
        : {
            snapshot_path: {
              name: "snapshot",
              callerPath: true,
              description:
                snapshot === true ? NATIVE_OPEN_HELP.snapshot : snapshot,
            },
          }),
      format: {
        name: "target-format",
        values: ["dos-com", "raw-binary", "gamecube-dol"],
        description: NATIVE_OPEN_HELP.format,
      },
      architecture: { description: NATIVE_OPEN_HELP.architecture },
      entry_point: {
        name: "entry-point",
        description: NATIVE_OPEN_HELP.entryPoint,
      },
      base_address: {
        name: "base-address",
        description: NATIVE_OPEN_HELP.baseAddress,
      },
      architecture_variant: {
        name: "architecture-variant",
        description: NATIVE_OPEN_HELP.architectureVariant,
      },
      vector_table_address: {
        name: "vector-table-address",
        description: NATIVE_OPEN_HELP.vectorTableAddress,
      },
      memory_regions: {
        name: "memory-regions",
        jsonText: true,
        description: NATIVE_OPEN_HELP.memoryRegions,
      },
      dsym_path: {
        name: "dsym-path",
        description: "Load a matching .dSYM bundle for a Mach-O executable",
      },
      function_bounds_path: {
        name: "function-bounds",
        callerPath: true,
        description: NATIVE_OPEN_HELP.functionBounds,
      },
      function_bounds_only: {
        name: "function-bounds-only",
        description: NATIVE_OPEN_HELP.functionBoundsOnly,
      },
      provider_id: { name: "provider", description: NATIVE_OPEN_HELP.provider },
    },
  },
});
