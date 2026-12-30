import { hexLiteral as hexAddress } from "./hexLiteral.js";
import { hexWord } from "../kernel/hexWord.js";
import { z } from "zod";

import type {
  BinaryArchitecture,
  RawBinaryArchitecture,
  RawBinaryLoad,
  RawMemoryRegion,
} from "./binaryTargetTypes.js";
import type { TargetFormatHint } from "./targetFormats.js";
import type { JsonValue } from "./jsonValue.js";
import {
  ARCHITECTURE_VARIANT_NAMES,
  POWERPC_E200_VARIANTS,
  RAW_ENTRY_BASES,
  RAW_ENTRY_ISA_MODES,
  RAW_ENTRY_ROLES,
  architectureVariantRow,
  architectureVariantSchema,
  isPowerPcE200Variant,
  powerPcIsaModeSchema,
  type ArchitectureVariant,
  type PowerPcIsaMode,
} from "./architectureVariant.js";
import { BinaryReader } from "./binaryContainer.js";
import { err, ok, type Result } from "./result.js";

export const BINARY_ARCHITECTURES = [
  "x86",
  "x86_64",
  "arm",
  "arm64",
  "powerpc",
  "6502",
  "m68k",
  "8051",
] as const satisfies readonly BinaryArchitecture[];

export const MAX_RAW_MEMORY_REGIONS = 64;
export const RAW_MEMORY_REGION_NAME = /^[A-Za-z0-9_.-]{1,64}$/u;

const RAW_BINARY_ARCHITECTURE_LIST = new Intl.ListFormat("en", {
  type: "disjunction",
}).format(BINARY_ARCHITECTURES);

export const binaryArchitectureSchema = z.enum(BINARY_ARCHITECTURES);

export const RAW_BINARY_ENTRY_POINT = /^0x[0-9A-Fa-f]{1,16}$/u;

export const rawBinaryEntryPointSchema = z
  .string()
  .regex(RAW_BINARY_ENTRY_POINT, {
    message: "entry_point must be a hexadecimal address of the form 0x…",
  });

export const rawBinaryBaseAddressSchema = z
  .string()
  .regex(RAW_BINARY_ENTRY_POINT, {
    message: "base_address must be a hexadecimal address of the form 0x…",
  });

export const rawBinaryVectorTableAddressSchema = z
  .string()
  .regex(RAW_BINARY_ENTRY_POINT, {
    message:
      "vector_table_address must be a hexadecimal address of the form 0x…",
  });

export const rawMemoryRegionInputSchema = z.strictObject({
  name: z
    .string()
    .regex(RAW_MEMORY_REGION_NAME, {
      message:
        "memory region name must be 1..64 characters of A-Z, a-z, 0-9, _, ., or -",
    })
    .describe("Unique block name in the loaded image; cannot be 'image'."),
  address: rawBinaryBaseAddressSchema.describe(
    "Start address (0xhex) of this memory region.",
  ),
  size: z
    .int()
    .min(1)
    .max(0xffff_ffff)
    .describe("Region length in bytes (1..0xffffffff)."),
  kind: z
    .enum(["uninitialized", "file"])
    .default("uninitialized")
    .describe(
      "uninitialized for SRAM/MMIO/peripherals, or file to map a slice of the raw image at file_offset.",
    ),
  file_offset: z
    .int()
    .min(0)
    .max(Number.MAX_SAFE_INTEGER)
    .optional()
    .describe("Byte offset in the raw file; required only when kind is file."),
  readable: z.boolean().optional(),
  writable: z.boolean().optional(),
  executable: z.boolean().optional(),
  volatile: z.boolean().optional(),
  isa_mode: powerPcIsaModeSchema
    .optional()
    .describe(
      "Optional PowerPC e200 decoding context for this region: vle (mixed 16/32-bit VLE) or booke (classic 32-bit Book E).",
    ),
});
export type RawMemoryRegionInput = z.input<typeof rawMemoryRegionInputSchema>;

export const rawMemoryRegionIdentitySchema = z.strictObject({
  name: z.string().regex(RAW_MEMORY_REGION_NAME),
  address: rawBinaryBaseAddressSchema,
  size: z.int().min(1).max(0xffff_ffff),
  kind: z.enum(["uninitialized", "file"]),
  file_offset: z.int().min(0).max(Number.MAX_SAFE_INTEGER).exactOptional(),
  readable: z.boolean(),
  writable: z.boolean(),
  executable: z.boolean(),
  volatile: z.boolean(),
  isa_mode: powerPcIsaModeSchema.exactOptional(),
});
export type RawMemoryRegionIdentity = z.infer<
  typeof rawMemoryRegionIdentitySchema
>;

export const rawMemoryRegionsInputSchema = z
  .array(rawMemoryRegionInputSchema)
  .min(1)
  .max(MAX_RAW_MEMORY_REGIONS);

export interface CanonicalRawBinaryEntry {
  readonly source: string;
  readonly canonical: string;
  readonly value: bigint;
}

export const parseRawBinaryEntryPoint = (
  value: string,
): Result<CanonicalRawBinaryEntry, string> => {
  if (!RAW_BINARY_ENTRY_POINT.test(value))
    return err("entry_point must be a hexadecimal address of the form 0x…");
  const parsed = BigInt(value);
  return ok({
    source: value,
    canonical: `0x${parsed.toString(16)}`,
    value: parsed,
  });
};

const validateRawBinaryLength = (length: number): Result<null, string> =>
  Number.isSafeInteger(length) && length >= 1
    ? ok(null)
    : err("raw-binary requires at least one file byte");

export interface NativeLoadSelection {
  readonly format?: TargetFormatHint;
  readonly architecture?: BinaryArchitecture;
  readonly entryPoint?: string;
  readonly baseAddress?: string;
  readonly architectureVariant?: ArchitectureVariant;
  readonly vectorTableAddress?: string;
  readonly memoryRegions?: readonly RawMemoryRegionInput[];
}

export interface RawBinaryAdmission {
  readonly architecture: RawBinaryArchitecture;
  readonly load: RawBinaryLoad;
}

export interface RawBinaryAdmissionRejection {
  readonly reason: string;
  readonly constraint: "load_selection_rejected" | "file_format_rejected";
  readonly field?: LoadSelectionIssue["field"];
  readonly diagnostics?: Readonly<Record<string, JsonValue>>;
}

export interface RawBinaryVectorTableRead {
  readonly fileOffset: number;
  readonly byteLength: number;
  readonly admit: (
    words: Uint8Array,
  ) => Result<RawBinaryAdmission, RawBinaryAdmissionRejection>;
}

export const isLegacyRawLoad = (load: RawBinaryLoad): boolean =>
  load.architectureVariant === undefined &&
  (load.memoryRegions === undefined || load.memoryRegions.length === 0) &&
  load.entrySource.kind === "caller" &&
  load.baseAddress === load.entryPoint;

export const rawEntryRoleAndBasis = (
  load: RawBinaryLoad,
): {
  readonly role: (typeof RAW_ENTRY_ROLES)[number];
  readonly basis: (typeof RAW_ENTRY_BASES)[number];
} =>
  load.entrySource.kind === "vector-table"
    ? { role: "reset", basis: "vector-table" }
    : { role: "entry", basis: "caller" };

export const rawMemoryRegionToIdentity = (
  region: RawMemoryRegion,
): RawMemoryRegionIdentity => ({
  name: region.name,
  address: region.address,
  size: region.size,
  kind: region.backing.kind,
  ...(region.backing.kind === "file"
    ? { file_offset: region.backing.fileOffset }
    : {}),
  readable: region.readable,
  writable: region.writable,
  executable: region.executable,
  volatile: region.volatile,
  ...(region.isaMode === undefined ? {} : { isa_mode: region.isaMode }),
});

export const rawLoadIdentitySchema = z.strictObject({
  version: z.literal(1),
  base_address: rawBinaryBaseAddressSchema,
  architecture_variant: architectureVariantSchema.exactOptional(),
  vector_table_address: rawBinaryVectorTableAddressSchema.exactOptional(),
  memory_regions: z
    .array(rawMemoryRegionIdentitySchema)
    .min(1)
    .max(MAX_RAW_MEMORY_REGIONS)
    .exactOptional(),
  entries: z
    .array(
      z.strictObject({
        address: rawBinaryEntryPointSchema,
        isa_mode: z.enum(RAW_ENTRY_ISA_MODES).exactOptional(),
        role: z.enum(RAW_ENTRY_ROLES),
        basis: z.enum(RAW_ENTRY_BASES),
      }),
    )
    .min(1),
});
export type RawLoadIdentity = z.infer<typeof rawLoadIdentitySchema>;

export const rawLoadAddressFields = (load: RawBinaryLoad) => ({
  base_address: load.baseAddress,
  ...(load.architectureVariant === undefined
    ? {}
    : { architecture_variant: load.architectureVariant }),
  ...(load.entrySource.kind === "vector-table"
    ? { vector_table_address: load.entrySource.address }
    : {}),
  ...(load.memoryRegions === undefined || load.memoryRegions.length === 0
    ? {}
    : {
        memory_regions: load.memoryRegions.map(rawMemoryRegionToIdentity),
      }),
});

export const rawLoadIdentity = (
  load: RawBinaryLoad,
): RawLoadIdentity | undefined =>
  isLegacyRawLoad(load)
    ? undefined
    : {
        version: 1,
        ...rawLoadAddressFields(load),
        entries: [
          {
            address: load.entryPoint,
            ...(load.entryIsaMode === undefined
              ? {}
              : { isa_mode: load.entryIsaMode }),
            ...rawEntryRoleAndBasis(load),
          },
        ],
      };

const addressWidth = (architecture: BinaryArchitecture): bigint =>
  architecture === "6502" || architecture === "8051"
    ? 0xffffn
    : architecture === "x86" ||
        architecture === "arm" ||
        architecture === "m68k" ||
        architecture === "powerpc"
      ? 0xffffffffn
      : 0xffffffffffffffffn;

export const VECTOR_TABLE_ALIGNMENT = 128n;
const VECTOR_TABLE_READ_BYTES = 8;
const VECTOR_TABLE_READ_LAST = BigInt(VECTOR_TABLE_READ_BYTES - 1);
const selectionRejected = (
  reason: string,
  field: LoadSelectionIssue["field"] | undefined,
  diagnostics?: Readonly<Record<string, JsonValue>>,
): Result<never, RawBinaryAdmissionRejection> =>
  err({
    reason,
    constraint: "load_selection_rejected",
    ...(field === undefined ? {} : { field }),
    ...(diagnostics === undefined ? {} : { diagnostics }),
  });

const parseRawBinaryAddress = (
  value: unknown,
  field: "base_address" | "vector_table_address",
): Result<CanonicalRawBinaryEntry, RawBinaryAdmissionRejection> =>
  typeof value === "string" && RAW_BINARY_ENTRY_POINT.test(value)
    ? ok({
        source: value,
        canonical: hexAddress(BigInt(value)),
        value: BigInt(value),
      })
    : selectionRejected(
        `${field} must be a hexadecimal address of the form 0x…`,
        field,
      );

const armThumbEntryNote =
  "; an odd address can be a Thumb function pointer with bit 0 set, but raw-binary arm without architecture_variant decodes ARM state only, so the entry was not adjusted";

const admitRawMemoryRegions = (
  rawRegions: unknown,
  architecture: RawBinaryArchitecture,
  baseStart: bigint,
  baseLast: bigint,
  fileBytes: number,
  maxAddress: bigint,
): Result<
  readonly RawMemoryRegion[] | undefined,
  RawBinaryAdmissionRejection
> => {
  if (rawRegions === undefined) return ok(undefined);
  const parsed = rawMemoryRegionsInputSchema.safeParse(rawRegions);
  if (!parsed.success)
    return selectionRejected(
      parsed.error.issues[0]?.message ?? "memory_regions is malformed",
      "memory_regions",
    );
  const seenNames = new Set<string>(["image"]);
  const ranges: {
    readonly name: string;
    readonly start: bigint;
    readonly end: bigint;
    readonly region: RawMemoryRegion;
  }[] = [];
  for (const item of parsed.data) {
    if (seenNames.has(item.name))
      return selectionRejected(
        item.name === "image"
          ? "memory_regions cannot use the reserved block name 'image'"
          : `memory_regions contains duplicate region name ${item.name}`,
        "memory_regions",
      );
    seenNames.add(item.name);
    const start = BigInt(item.address);
    const end = start + BigInt(item.size) - 1n;
    const canonicalAddress = hexAddress(start);
    if (start > maxAddress || end > maxAddress)
      return selectionRejected(
        `memory region ${item.name} at ${canonicalAddress} (${item.size} bytes) exceeds the ${architecture} address width`,
        "memory_regions",
      );
    if (start <= baseLast && baseStart <= end)
      return selectionRejected(
        `memory region ${item.name} (${canonicalAddress}..${hexAddress(end)}) overlaps the base image mapped at ${hexAddress(baseStart)}..${hexAddress(baseLast)}`,
        "memory_regions",
      );
    if (item.kind === "file") {
      if (item.file_offset === undefined)
        return selectionRejected(
          `file-backed memory region ${item.name} requires file_offset`,
          "memory_regions",
        );
      if (item.file_offset + item.size > fileBytes)
        return selectionRejected(
          `file-backed memory region ${item.name} (${item.file_offset}+${item.size}) exceeds the ${fileBytes}-byte raw image`,
          "memory_regions",
        );
    } else if (item.file_offset !== undefined)
      return selectionRejected(
        `uninitialized memory region ${item.name} cannot specify file_offset`,
        "memory_regions",
      );
    if (item.isa_mode !== undefined && architecture !== "powerpc")
      return selectionRejected(
        `memory region ${item.name} isa_mode applies only to PowerPC e200 raw images`,
        "memory_regions",
      );
    const isFile = item.kind === "file";
    const region: RawMemoryRegion = {
      name: item.name,
      address: canonicalAddress,
      size: item.size,
      backing: isFile
        ? { kind: "file", fileOffset: item.file_offset as number }
        : { kind: "uninitialized" },
      readable: item.readable ?? true,
      writable: item.writable ?? !isFile,
      executable: item.executable ?? isFile,
      volatile: item.volatile ?? false,
      ...(item.isa_mode === undefined ? {} : { isaMode: item.isa_mode }),
    };
    ranges.push({ name: item.name, start, end, region });
  }
  ranges.sort((left, right) =>
    left.start < right.start ? -1 : left.start > right.start ? 1 : 0,
  );
  for (let index = 1; index < ranges.length; index += 1) {
    const previous = ranges[index - 1];
    const current = ranges[index];
    if (
      previous !== undefined &&
      current !== undefined &&
      current.start <= previous.end
    )
      return selectionRejected(
        `memory region ${current.name} overlaps ${previous.name}`,
        "memory_regions",
      );
  }
  return ok(ranges.map((item) => item.region));
};

export const admitRawBinary = (input: {
  readonly architecture: unknown;
  readonly entryPoint: unknown;
  readonly baseAddress?: unknown;
  readonly architectureVariant?: unknown;
  readonly vectorTableAddress?: unknown;
  readonly memoryRegions?: unknown;
  readonly fileBytes: number;
}): Result<
  RawBinaryAdmission | RawBinaryVectorTableRead,
  RawBinaryAdmissionRejection
> => {
  const architecture = binaryArchitectureSchema.safeParse(input.architecture);
  if (!architecture.success)
    return selectionRejected(
      `raw-binary format requires architecture (${RAW_BINARY_ARCHITECTURE_LIST})`,
      "architecture",
    );
  const variant = architectureVariantRow(input.architectureVariant);
  if (input.architectureVariant !== undefined && variant === undefined)
    return selectionRejected(
      `architecture_variant must be one of ${ARCHITECTURE_VARIANT_NAMES.join(", ")}`,
      "architecture_variant",
    );
  const issue = rawBinaryVariantSelectionIssue({
    ...input,
    architecture: architecture.data,
  });
  if (issue !== undefined) return selectionRejected(issue.message, issue.field);
  let entry: CanonicalRawBinaryEntry | undefined;
  if (
    input.entryPoint !== undefined ||
    variant === undefined ||
    !variant.vectorTable
  ) {
    if (typeof input.entryPoint !== "string")
      return selectionRejected(
        "raw-binary format requires entry_point as a hexadecimal address of the form 0x…",
        "entry_point",
      );
    const parsed = parseRawBinaryEntryPoint(input.entryPoint);
    if (!parsed.ok) return selectionRejected(parsed.error, "entry_point");
    entry = parsed.value;
  }
  let base: CanonicalRawBinaryEntry | undefined;
  if (input.baseAddress !== undefined) {
    const parsed = parseRawBinaryAddress(input.baseAddress, "base_address");
    if (!parsed.ok) return parsed;
    base = parsed.value;
  }
  if (entry !== undefined && variant?.architecture !== "powerpc") {
    if (variant !== undefined) {
      if (entry.value % 2n !== 0n) {
        const codeAddress = hexAddress(entry.value - 1n);
        return selectionRejected(
          `raw-binary ${variant.name} entry_point ${entry.canonical} is a Thumb interworking address with bit 0 set; its code address is ${codeAddress}`,
          "entry_point",
          {
            entry_point: entry.source,
            code_address: codeAddress,
            isa_mode: variant.isaMode,
            suggestion:
              "Omit entry_point to read Reset from the vector table, or pass code_address as entry_point.",
          },
        );
      }
    } else if (
      (architecture.data === "arm" || architecture.data === "arm64") &&
      entry.value % 4n !== 0n
    )
      return selectionRejected(
        `raw-binary ${architecture.data} entry_point ${entry.canonical} must be 4-byte aligned${
          architecture.data === "arm" && entry.value % 2n === 1n
            ? armThumbEntryNote
            : ""
        }`,
        "entry_point",
        architecture.data === "arm" && entry.value % 2n !== 0n
          ? {
              entry_point: entry.source,
              suggestion:
                "An odd ARM entry is usually a Thumb address. For Cortex-M code, give architecture_variant and base_address, and omit entry_point to read Reset from the vector table.",
            }
          : undefined,
      );
    else if (architecture.data === "m68k" && entry.value % 2n !== 0n)
      return selectionRejected(
        `raw-binary m68k entry_point ${entry.canonical} must be 2-byte aligned`,
        "entry_point",
      );
  }
  const length = validateRawBinaryLength(input.fileBytes);
  if (!length.ok)
    return err({ reason: length.error, constraint: "file_format_rejected" });
  const start = base ?? entry;
  if (start === undefined)
    throw new Error("raw-binary admission lost both base and entry");
  const last = start.value + BigInt(input.fileBytes) - 1n;
  const max = addressWidth(architecture.data);
  if (start.value > max || last > max)
    return selectionRejected(
      `raw-binary mapping from ${start.canonical} must fit in the ${architecture.data} address width`,
      base === undefined ? "entry_point" : "base_address",
    );
  const regionsResult = admitRawMemoryRegions(
    input.memoryRegions,
    architecture.data,
    start.value,
    last,
    input.fileBytes,
    max,
  );
  if (!regionsResult.ok) return regionsResult;
  const memoryRegions = regionsResult.value;
  const mapped = `${start.canonical}..${hexAddress(last)}`;
  let resolvedEntryIsaMode: PowerPcIsaMode | "thumb" | undefined =
    variant?.isaMode;
  if (entry !== undefined) {
    const inBase = entry.value >= start.value && entry.value <= last;
    const containingRegion = memoryRegions?.find(
      (region) =>
        region.backing.kind === "file" &&
        entry.value >= BigInt(region.address) &&
        entry.value <= BigInt(region.address) + BigInt(region.size) - 1n,
    );
    if (variant !== undefined && variant.architecture === "powerpc") {
      const effectiveMode: PowerPcIsaMode =
        containingRegion?.isaMode ?? (variant.isaMode as PowerPcIsaMode);
      resolvedEntryIsaMode = effectiveMode;
      const alignment = effectiveMode === "vle" ? 2n : 4n;
      if (entry.value % alignment !== 0n)
        return selectionRejected(
          `raw-binary ${variant.name} entry_point ${entry.canonical} must be ${alignment}-byte aligned in ${effectiveMode} mode`,
          "entry_point",
        );
    }
    if (!inBase && containingRegion === undefined)
      return selectionRejected(
        `raw-binary entry_point ${entry.canonical} must lie inside the image mapped at ${mapped}${
          memoryRegions?.some((region) => region.backing.kind === "file")
            ? " or a file-backed memory region"
            : ""
        }`,
        "entry_point",
      );
    return ok({
      architecture: architecture.data,
      load: {
        baseAddress: start.canonical,
        ...(variant === undefined
          ? {}
          : {
              architectureVariant: variant.name,
              ...(resolvedEntryIsaMode === undefined
                ? {}
                : { entryIsaMode: resolvedEntryIsaMode }),
            }),
        ...(memoryRegions === undefined ? {} : { memoryRegions }),
        entryPoint: entry.canonical,
        entrySource: { kind: "caller" },
      },
    });
  }
  const shared = {
    baseAddress: start.canonical,
    ...(variant === undefined
      ? {}
      : { architectureVariant: variant.name, entryIsaMode: variant.isaMode }),
    ...(memoryRegions === undefined ? {} : { memoryRegions }),
  };
  if (variant === undefined)
    throw new Error("raw-binary admission derived an entry without a variant");
  let table = start;
  const tableField =
    input.vectorTableAddress === undefined
      ? "base_address"
      : "vector_table_address";
  if (input.vectorTableAddress !== undefined) {
    const parsed = parseRawBinaryAddress(
      input.vectorTableAddress,
      "vector_table_address",
    );
    if (!parsed.ok) return parsed;
    table = parsed.value;
  }
  if (table.value % VECTOR_TABLE_ALIGNMENT !== 0n)
    return selectionRejected(
      `raw-binary vector table at ${table.canonical} must be ${VECTOR_TABLE_ALIGNMENT}-byte aligned, as VTOR requires${
        input.vectorTableAddress === undefined
          ? "; it is at base_address unless vector_table_address is given"
          : ""
      }`,
      tableField,
    );
  if (table.value < start.value || table.value > last)
    return selectionRejected(
      `raw-binary vector table at ${table.canonical} must lie inside the image mapped at ${mapped}`,
      tableField,
    );
  if (table.value + VECTOR_TABLE_READ_LAST > last)
    return selectionRejected(
      `raw-binary file ends before the Reset vector at ${hexAddress(table.value + 4n)}; the vector table at ${table.canonical} needs ${VECTOR_TABLE_READ_BYTES} bytes`,
      input.vectorTableAddress === undefined ? undefined : tableField,
    );
  return ok({
    fileOffset: Number(table.value - start.value),
    byteLength: VECTOR_TABLE_READ_BYTES,
    admit: (words) => {
      if (words.byteLength !== VECTOR_TABLE_READ_BYTES)
        return err({
          reason: `raw-binary vector table at ${table.canonical} could not be read in full`,
          constraint: "file_format_rejected",
        });
      const reader = BinaryReader.fromView(words, true, "raw-binary");
      const stackPointer = hexWord(reader.u32(0));
      const resetWord = reader.u32(4);
      const reset = hexWord(resetWord);
      const observed = {
        vector_table_address: table.canonical,
        initial_stack_pointer: stackPointer,
        reset_vector: reset,
      };
      if (resetWord % 2 === 0)
        return selectionRejected(
          `raw-binary Reset vector ${reset} at ${hexAddress(table.value + 4n)} is even; an M-profile Reset handler runs in Thumb state, so bit 0 must be set`,
          undefined,
          observed,
        );
      const code = BigInt(resetWord - 1);
      if (code < start.value || code > last)
        return selectionRejected(
          `raw-binary Reset vector ${reset} points to ${hexAddress(code)}, outside the image mapped at ${mapped}`,
          undefined,
          observed,
        );
      if (code >= table.value && code <= table.value + VECTOR_TABLE_READ_LAST)
        return selectionRejected(
          `raw-binary Reset vector ${reset} points to ${hexAddress(code)}, inside the vector-table words read at ${table.canonical}`,
          undefined,
          observed,
        );
      return ok({
        architecture: architecture.data,
        load: {
          ...shared,
          entryPoint: hexAddress(code),
          entrySource: {
            kind: "vector-table",
            address: table.canonical,
            resetVector: reset,
            initialStackPointer: stackPointer,
          },
        },
      });
    },
  });
};

export interface LoadSelectionIssue {
  readonly field:
    | "architecture"
    | "entry_point"
    | "base_address"
    | "architecture_variant"
    | "vector_table_address"
    | "memory_regions";
  readonly message: string;
}

const RAW_ONLY_INPUTS =
  "base_address, architecture_variant, vector_table_address and memory_regions apply only with format=raw-binary";

export const rawBinaryVariantSelectionIssue = (input: {
  readonly architecture?: unknown;
  readonly entryPoint?: unknown;
  readonly baseAddress?: unknown;
  readonly architectureVariant?: unknown;
  readonly vectorTableAddress?: unknown;
  readonly memoryRegions?: unknown;
}): LoadSelectionIssue | undefined => {
  const variant = architectureVariantRow(input.architectureVariant);
  if (variant !== undefined && variant.architecture !== input.architecture)
    return {
      field: "architecture_variant",
      message: `architecture_variant ${variant.name} requires architecture ${variant.architecture}`,
    };
  if (
    input.architecture === "powerpc" &&
    input.architectureVariant === undefined
  )
    return {
      field: "architecture_variant",
      message: `raw-binary powerpc requires architecture_variant (${POWERPC_E200_VARIANTS.join(" or ")}) to select VLE versus classic Book E decoding`,
    };
  if (
    input.architectureVariant !== undefined &&
    input.baseAddress === undefined
  )
    return {
      field: "base_address",
      message:
        "architecture_variant requires base_address, the address of file offset 0",
    };
  if (
    input.baseAddress !== undefined &&
    input.architectureVariant === undefined
  )
    return {
      field: "base_address",
      message: "base_address applies only with architecture_variant",
    };
  if (input.memoryRegions !== undefined && !isPowerPcE200Variant(variant?.name))
    return {
      field: "memory_regions",
      message: `memory_regions applies only with PowerPC e200 raw-binary variants (${POWERPC_E200_VARIANTS.join(" or ")})`,
    };
  if (
    input.vectorTableAddress !== undefined &&
    variant !== undefined &&
    !variant.vectorTable
  )
    return {
      field: "vector_table_address",
      message: `vector_table_address applies only to ARM M-profile variants, not ${variant.name}`,
    };
  if (input.entryPoint !== undefined)
    return input.vectorTableAddress === undefined
      ? undefined
      : {
          field: "vector_table_address",
          message:
            "vector_table_address locates Reset only when entry_point is omitted",
        };
  if (variant !== undefined && !variant.vectorTable)
    return {
      field: "entry_point",
      message: `raw-binary ${variant.name} requires an explicit entry_point`,
    };
  if (
    input.baseAddress === undefined &&
    input.architectureVariant === undefined &&
    input.vectorTableAddress === undefined &&
    input.memoryRegions === undefined
  )
    return undefined;
  return input.architectureVariant !== undefined &&
    input.baseAddress !== undefined
    ? undefined
    : {
        field: "entry_point",
        message:
          "entry_point may be omitted only with architecture_variant and base_address; Reset is then read from the vector table",
      };
};

export const rawBinarySelectionError = (input: {
  readonly format?: TargetFormatHint;
  readonly architecture?: unknown;
  readonly entryPoint?: unknown;
  readonly baseAddress?: unknown;
  readonly architectureVariant?: unknown;
  readonly vectorTableAddress?: unknown;
  readonly memoryRegions?: unknown;
}): LoadSelectionIssue | undefined => {
  const hasArchitecture = input.architecture !== undefined;
  const hasEntry = input.entryPoint !== undefined;
  const hasBase = input.baseAddress !== undefined;
  const hasVariant = input.architectureVariant !== undefined;
  const hasVectorTable = input.vectorTableAddress !== undefined;
  const hasMemoryRegions = input.memoryRegions !== undefined;
  const rawOnlyField = hasBase
    ? "base_address"
    : hasVariant
      ? "architecture_variant"
      : hasVectorTable
        ? "vector_table_address"
        : hasMemoryRegions
          ? "memory_regions"
          : undefined;
  if (input.format === "gamecube-dol") {
    if (hasArchitecture)
      return {
        field: "architecture",
        message:
          "format=gamecube-dol takes its architecture from the DOL header; omit architecture",
      };
    return rawOnlyField === undefined
      ? undefined
      : { field: rawOnlyField, message: RAW_ONLY_INPUTS };
  }
  if (input.format === "raw-binary") {
    if (!hasArchitecture)
      return {
        field: "architecture",
        message:
          rawOnlyField === undefined
            ? "format=raw-binary requires architecture and entry_point"
            : "format=raw-binary requires architecture",
      };
    const issue = rawBinaryVariantSelectionIssue(input);
    if (issue !== undefined) return issue;
    return hasEntry || rawOnlyField !== undefined
      ? undefined
      : {
          field: "entry_point",
          message: "format=raw-binary requires architecture and entry_point",
        };
  }
  if (hasArchitecture || hasEntry)
    return {
      field: hasArchitecture ? "architecture" : "entry_point",
      message: "architecture and entry_point apply only with format=raw-binary",
    };
  return rawOnlyField === undefined
    ? undefined
    : { field: rawOnlyField, message: RAW_ONLY_INPUTS };
};
