import type { GhidraLanguageOverride } from "../config/ghidraLanguageOverride.js";
import {
  isPowerPcE200Variant,
  type ArchitectureVariant,
  type RawEntryIsaMode,
} from "../domain/architectureVariant.js";
import type {
  BinaryTarget,
  RawBinaryLoad,
  RawMemoryRegion,
} from "../domain/binaryTargetTypes.js";
import { hexLiteral as hex } from "../domain/hexLiteral.js";
import {
  isLegacyRawLoad,
  type RawBinaryAdmission,
} from "../domain/rawBinary.js";

export interface GhidraRawBinaryLanguage {
  readonly languageId: string;
  readonly compilerSpecId?: string;
  readonly defaultAddressSpace: "ram" | "RAM" | "CODE";
}

export const GHIDRA_VARIANT_LANGUAGES = {
  "armv6-m": "ARM:LE:32:Cortex",
  "armv7-m": "ARM:LE:32:Cortex",
  "armv7e-m": "ARM:LE:32:Cortex",
  "armv8-m.base": "ARM:LE:32:v8-m",
  "armv8-m.main": "ARM:LE:32:v8-m",
  "armv8.1-m.main": "ARM:LE:32:v8-m",
  "e200-vle": "PowerPC:BE:64:VLE-32addr",
  "e200-booke": "PowerPC:BE:32:e500",
} as const satisfies Record<ArchitectureVariant, string>;

const GHIDRA_LOW_OVERHEAD_LOOPS =
  "Ghidra 12.2 decodes the ARMv8.1-M low-overhead-loop branches WLS and LE, but their targets can be wrong and LE has no fall-through, so code after such a loop may be left undisassembled.";

const GHIDRA_POWERPC_E200_VLE_DEFAULT_LIMITATION =
  "Stock Ghidra 12.2 includes ppc_vle.sinc only in its 32-bit-addressed PowerPC:BE:64:VLE-32addr (and VLEALT-32addr) languages, which model 32-bit addresses with 64-bit GPR definitions; e200-specific 32-bit GPR extensions or APUs (such as EFPU2 or LSP) can be selected via REA_GHIDRA_LANGUAGE_ID and REA_GHIDRA_COMPILER_SPEC_ID (for example PowerPC:BE:32:VLE-e200).";

const GHIDRA_POWERPC_E200_BOOKE_DEFAULT_LIMITATION =
  "Stock Ghidra uses PowerPC:BE:32:e500 by default for classic 32-bit big-endian Book E firmware; e200-specific APUs (such as EFPU2 or LSP) or mixed VLE regions require selecting a matching installed Ghidra language via REA_GHIDRA_LANGUAGE_ID and REA_GHIDRA_COMPILER_SPEC_ID (for example PowerPC:BE:32:VLE-e200 or PowerPC:BE:64:VLE-32addr).";

export const GHIDRA_VARIANT_LIMITATIONS = {
  "armv6-m": [],
  "armv7-m": [],
  "armv7e-m": [],
  "armv8-m.base": [],
  "armv8-m.main": [],
  "armv8.1-m.main": [GHIDRA_LOW_OVERHEAD_LOOPS],
  "e200-vle": [GHIDRA_POWERPC_E200_VLE_DEFAULT_LIMITATION],
  "e200-booke": [GHIDRA_POWERPC_E200_BOOKE_DEFAULT_LIMITATION],
} as const satisfies Record<ArchitectureVariant, readonly string[]>;

export const GHIDRA_RAW_ENTRY_CONTEXT = {
  thumb: {
    register: "TMode",
    value: "0x1",
    commitment: "thumb-tmode-1-before-analysis",
    mode: "assert",
  },
  vle: {
    register: "vle",
    value: "0x1",
    commitment: "powerpc-vle-1-before-analysis",
    mode: "set",
  },
  booke: {
    register: "vle",
    value: "0x0",
    commitment: "powerpc-vle-0-before-analysis",
    mode: "set",
  },
} as const satisfies Record<
  RawEntryIsaMode,
  {
    readonly register: string;
    readonly value: string;
    readonly commitment: string;
    readonly mode: "assert" | "set";
  }
>;

export const GHIDRA_PROCESSOR_LABELS_NOT_APPLIED = "not-applied";

export const ghidraVariantProcessorLabels = (
  variant: ArchitectureVariant | undefined,
): typeof GHIDRA_PROCESSOR_LABELS_NOT_APPLIED | undefined =>
  variant === undefined ? undefined : GHIDRA_PROCESSOR_LABELS_NOT_APPLIED;

export const isAdmittedPowerPcE200LanguageId = (languageId: string): boolean =>
  languageId.startsWith("PowerPC:BE:32:") ||
  languageId === "PowerPC:BE:64:VLE-32addr" ||
  languageId === "PowerPC:BE:64:VLEALT-32addr";

export const ghidraRawBinaryLanguageOverrideUnsupportedReason = (
  target: Extract<BinaryTarget, { format: "raw-binary" }>,
  override: GhidraLanguageOverride | undefined,
): string | null => {
  if (override === undefined) return null;
  if (!isPowerPcE200Variant(target.rawLoad.architectureVariant))
    return "Processor or compiler specification overrides cannot replace the admitted raw-binary import.";
  return isAdmittedPowerPcE200LanguageId(override.languageId)
    ? null
    : `A PowerPC e200 raw-binary import requires a PowerPC:BE:32:*, PowerPC:BE:64:VLE-32addr, or PowerPC:BE:64:VLEALT-32addr language; ${override.languageId} is not a big-endian 32-bit-address PowerPC variant.`;
};

export const ghidraRawBinaryLanguage = (
  architecture: RawBinaryAdmission["architecture"],
  variant?: ArchitectureVariant,
  override?: GhidraLanguageOverride,
): GhidraRawBinaryLanguage => {
  if (override !== undefined && isPowerPcE200Variant(variant))
    return {
      languageId: override.languageId,
      ...(override.compilerSpecId === undefined
        ? {}
        : { compilerSpecId: override.compilerSpecId }),
      defaultAddressSpace: "ram",
    };
  if (variant !== undefined)
    return {
      languageId: GHIDRA_VARIANT_LANGUAGES[variant],
      compilerSpecId: "default",
      defaultAddressSpace: "ram",
    };
  switch (architecture) {
    case "6502":
      return {
        languageId: "6502:LE:16:default",
        compilerSpecId: "default",
        defaultAddressSpace: "RAM",
      };
    case "8051":
      return {
        languageId: "8051:BE:16:default",
        compilerSpecId: "default",
        defaultAddressSpace: "CODE",
      };
    case "m68k":
      return {
        languageId: "68000:BE:32:default",
        compilerSpecId: "default",
        defaultAddressSpace: "ram",
      };
    case "x86":
      return {
        languageId: "x86:LE:32:default",
        compilerSpecId: "gcc",
        defaultAddressSpace: "ram",
      };
    case "x86_64":
      return {
        languageId: "x86:LE:64:default",
        compilerSpecId: "gcc",
        defaultAddressSpace: "ram",
      };
    case "arm":
      return {
        languageId: "ARM:LE:32:v7",
        compilerSpecId: "default",
        defaultAddressSpace: "ram",
      };
    case "arm64":
      return {
        languageId: "AARCH64:LE:64:v8A",
        compilerSpecId: "default",
        defaultAddressSpace: "ram",
      };
    case "powerpc":
      return {
        languageId: "PowerPC:BE:32:e500",
        compilerSpecId: "default",
        defaultAddressSpace: "ram",
      };
  }
};

export const ghidraRawMemoryRegionPlanFile = (
  regions: readonly RawMemoryRegion[],
  baseIsaMode?: "vle" | "booke",
): string =>
  [
    `plan 1 ${String(regions.length)} ${baseIsaMode ?? "default"}`,
    ...regions.map((region) => {
      const perms =
        `${region.readable ? "r" : "-"}` +
        `${region.writable ? "w" : "-"}` +
        `${region.executable ? "x" : "-"}` +
        `${region.volatile ? "v" : "-"}`;
      const offset =
        region.backing.kind === "file" ? hex(region.backing.fileOffset) : "-";
      const mode =
        region.isaMode ??
        (region.backing.kind === "file" || region.executable
          ? baseIsaMode
          : undefined) ??
        "default";
      return `region ${region.name} ${region.backing.kind} ${region.address} ${hex(region.size)} ${offset} ${perms} ${mode}`;
    }),
  ].join("\n") + "\n";

const GENERIC_RAW_LANGUAGES =
  "Little-endian generic Ghidra languages are used for x86, x86_64, arm, arm64, and NMOS 6502; m68k uses the big-endian 68000 default language, which decodes the 68040 superset; 8051 uses the big-endian 16-bit MCS-51 default language with CODE as its default space. Big-endian ARM, the 65C02 and 65816, separate 68020, 68030, CPU32 or ColdFire languages, and the 80251, 80390, MX51 and CIP-51 variants are not offered. ARM M-profile and PowerPC e200 code need architecture_variant.";

export const ghidraRawBinaryLimitations = (
  load: RawBinaryLoad,
  language: GhidraRawBinaryLanguage,
): string[] => {
  if (isLegacyRawLoad(load))
    return [
      "Headerless raw-binary analysis uses the caller-supplied architecture and entry address; file offset 0 is mapped at that address. Headers are not discovered from file bytes.",
      GENERIC_RAW_LANGUAGES,
      "Static analysis does not emulate reset vectors, memory-mapped I/O, or firmware boot sequences.",
    ];
  if (isPowerPcE200Variant(load.architectureVariant)) {
    const modeLabel =
      load.entryIsaMode === "booke"
        ? "classic 32-bit Book E (vle=0)"
        : "mixed 16/32-bit VLE (vle=1)";
    const regionNote =
      load.memoryRegions === undefined || load.memoryRegions.length === 0
        ? "Only the base file image is mapped. SRAM, peripheral and MMIO blocks are not created unless declared via memory_regions; reset, MMU/TLB setup, SDA anchors (r2/r13), and boot sequences are not emulated."
        : `Mapped ${String(load.memoryRegions.length)} caller-declared memory region(s) alongside the base file image; reset, MMU/TLB setup, SDA anchors (r2/r13), memory-mapped I/O, and boot sequences are not emulated.`;
    return [
      `Headerless raw-binary analysis maps file offset 0 at ${load.baseAddress} and seeds the entry ${load.entryPoint}. Headers are not discovered from file bytes.`,
      `The caller-named ${load.architectureVariant} variant is decoded with ${language.languageId} (${language.compilerSpecId ?? "language-default"}) in ${modeLabel} state.`,
      ...(language.languageId ===
      GHIDRA_VARIANT_LANGUAGES[load.architectureVariant]
        ? GHIDRA_VARIANT_LIMITATIONS[load.architectureVariant]
        : []),
      regionNote,
    ];
  }
  return [
    `Headerless raw-binary analysis maps file offset 0 at ${load.baseAddress} and seeds the entry ${load.entryPoint}. Headers are not discovered from file bytes.`,
    load.architectureVariant === undefined
      ? GENERIC_RAW_LANGUAGES
      : `The caller-named ${load.architectureVariant} variant is decoded with ${language.languageId} in Thumb state. The decoder does not refuse instructions that this profile lacks, and floating-point and TrustZone state are not modeled.`,
    ...(load.architectureVariant === undefined
      ? []
      : GHIDRA_VARIANT_LIMITATIONS[load.architectureVariant]),
    ...(load.entrySource.kind === "vector-table"
      ? [
          `The entry is the Reset vector ${load.entrySource.resetVector} read from the vector table at ${load.entrySource.address}, with bit 0 cleared. The initial stack pointer ${load.entrySource.initialStackPointer} is recorded and not validated.`,
        ]
      : []),
    "Only the file is mapped. SRAM, peripheral and system blocks are not created; Ghidra's processor-defined vector labels are not applied, so vectors other than Reset are neither labels nor entries; and reset, memory-mapped I/O, and boot sequences are not emulated.",
  ];
};
