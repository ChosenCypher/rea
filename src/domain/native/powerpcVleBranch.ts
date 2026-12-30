import { z } from "zod";
import { hexLiteral } from "../hexLiteral.js";
import type { PowerPcIsaMode } from "../architectureVariant.js";

export const POWERPC_CR_BITS = ["lt", "gt", "eq", "so"] as const;
export type PowerPcCrBit = (typeof POWERPC_CR_BITS)[number];

export const POWERPC_BRANCH_CONDITIONS = [
  "lt",
  "gt",
  "eq",
  "so",
  "ge",
  "le",
  "ne",
  "ns",
  "dnz",
  "dz",
  "dnzf",
  "dnzt",
  "dzf",
  "dzt",
] as const;
export type PowerPcBranchCondition = (typeof POWERPC_BRANCH_CONDITIONS)[number];

export const powerPcBranchDecodeSchema = z.strictObject({
  isa_mode: z.enum(["vle", "booke"]),
  encoding: z.enum(["se_bc", "e_bc", "bc"]),
  length: z.union([z.literal(2), z.literal(4)]),
  bytes: z.string().regex(/^(?:[a-f0-9]{4}|[a-f0-9]{8})$/u),
  mnemonic: z.string().min(1),
  condition: z.enum(POWERPC_BRANCH_CONDITIONS),
  sense: z.enum(["true", "false", "ctr-nonzero", "ctr-zero"]),
  cr_field: z.int().min(0).max(7).nullable(),
  cr_bit: z.enum(POWERPC_CR_BITS).nullable(),
  bo: z.int().min(0).max(31),
  bi: z.int().min(0).max(31).nullable(),
  displacement: z.int(),
  target_address: z.string().regex(/^0x[0-9a-f]+$/u),
  link: z.boolean(),
});
export type PowerPcBranchDecode = z.infer<typeof powerPcBranchDecodeSchema>;

export const powerPcBranchDisagreementSchema = z.strictObject({
  field: z.enum(["condition", "target"]),
  provider_value: z.string().min(1),
  isa_value: z.string().min(1),
  reason: z.string().min(1),
});
export type PowerPcBranchDisagreement = z.infer<
  typeof powerPcBranchDisagreementSchema
>;

export const powerPcBranchValidationSchema = z.strictObject({
  basis: z.literal("powerpc-isa-encoding"),
  isa_decode: powerPcBranchDecodeSchema,
  provider_mnemonic: z.string().min(1).nullable(),
  provider_condition: z.enum(POWERPC_BRANCH_CONDITIONS).nullable(),
  provider_target: z.string().min(1).nullable(),
  agreement: z.enum(["agrees", "disagrees", "provider-unclassified"]),
  disagreements: z.array(powerPcBranchDisagreementSchema),
});
export type PowerPcBranchValidation = z.infer<
  typeof powerPcBranchValidationSchema
>;

export interface PowerPcProviderBranchObservation {
  readonly provider: string;
  readonly providerVersion?: string | null;
  readonly mnemonic: string;
  readonly rawDisassembly?: string | null;
  readonly targetAddress?: string | null;
}

export const powerPcProviderComparisonObservationSchema = z.strictObject({
  provider: z.string().min(1),
  provider_version: z.string().min(1).nullable(),
  mnemonic: z.string().min(1),
  raw_disassembly: z.string().min(1).nullable(),
  condition: z.enum(POWERPC_BRANCH_CONDITIONS).nullable(),
  target_address: z.string().min(1).nullable(),
  isa_agreement: z.enum(["agrees", "disagrees", "provider-unclassified"]),
  disagreements: z.array(powerPcBranchDisagreementSchema),
});

export const powerPcBranchComparisonSchema = z.strictObject({
  address: z.string().regex(/^0x[0-9a-f]+$/u),
  bytes: z.string().regex(/^(?:[a-f0-9]{4}|[a-f0-9]{8})$/u),
  isa_decode: powerPcBranchDecodeSchema,
  providers: z.array(powerPcProviderComparisonObservationSchema).min(1),
  providers_agree: z.boolean(),
  disagreement_summary: z.array(z.string().min(1)),
});
export type PowerPcBranchComparison = z.infer<
  typeof powerPcBranchComparisonSchema
>;

const FALSE_CONDITIONS: readonly [
  PowerPcBranchCondition,
  PowerPcBranchCondition,
  PowerPcBranchCondition,
  PowerPcBranchCondition,
] = ["ge", "le", "ne", "ns"];

const TRUE_CONDITIONS: readonly [
  PowerPcBranchCondition,
  PowerPcBranchCondition,
  PowerPcBranchCondition,
  PowerPcBranchCondition,
] = ["lt", "gt", "eq", "so"];

const signExtend = (value: number, bits: number): number => {
  const signBit = 1 << (bits - 1);
  return (value & signBit) !== 0 ? value - (1 << bits) : value;
};

const wrap32 = (address: bigint): string => hexLiteral(address & 0xffff_ffffn);

const parseHexBytes = (hex: string): Uint8Array | null => {
  const normalized = hex.trim().toLowerCase();
  if (normalized.length === 0 || normalized.length % 2 !== 0) return null;
  if (!/^[0-9a-f]+$/u.test(normalized)) return null;
  const out = new Uint8Array(normalized.length / 2);
  for (let index = 0; index < out.length; index += 1)
    out[index] = Number.parseInt(
      normalized.slice(index * 2, index * 2 + 2),
      16,
    );
  return out;
};

const conditionMnemonic = (
  prefix: "se_b" | "e_b" | "b",
  condition: PowerPcBranchCondition,
  link: boolean,
): string => `${prefix}${condition}${link ? "l" : ""}`;

export const decodePowerPcConditionalBranch = (
  addressHex: string,
  bytesHex: string,
  isaMode: PowerPcIsaMode,
): PowerPcBranchDecode | null => {
  if (!/^0x[0-9a-fA-F]{1,16}$/u.test(addressHex)) return null;
  const raw = parseHexBytes(bytesHex);
  if (raw === null) return null;
  const address = BigInt(addressHex);
  const canonicalBytes = bytesHex.trim().toLowerCase();

  if (isaMode === "vle" && raw.length === 2) {
    const word = ((raw[0] ?? 0) << 8) | (raw[1] ?? 0);
    if (word >>> 11 !== 0x1c) return null;
    const bo16 = (word >>> 10) & 0x1;
    const bi16 = (word >>> 8) & 0x3;
    const bd8 = signExtend(word & 0xff, 8);
    const displacement = bd8 * 2;
    const condition =
      bo16 === 1 ? TRUE_CONDITIONS[bi16]! : FALSE_CONDITIONS[bi16]!;
    return {
      isa_mode: "vle",
      encoding: "se_bc",
      length: 2,
      bytes: canonicalBytes,
      mnemonic: conditionMnemonic("se_b", condition, false),
      condition,
      sense: bo16 === 1 ? "true" : "false",
      cr_field: 0,
      cr_bit: POWERPC_CR_BITS[bi16]!,
      bo: bo16,
      bi: bi16,
      displacement,
      target_address: wrap32(address + BigInt(displacement)),
      link: false,
    };
  }

  if (isaMode === "vle" && raw.length === 4) {
    const word =
      (((raw[0] ?? 0) << 24) |
        ((raw[1] ?? 0) << 16) |
        ((raw[2] ?? 0) << 8) |
        (raw[3] ?? 0)) >>>
      0;
    if (word >>> 22 !== 0x1e8) return null;
    const bo32 = (word >>> 20) & 0x3;
    const bi32 = (word >>> 16) & 0xf;
    const bd15 = signExtend((word >>> 1) & 0x7fff, 15);
    const displacement = bd15 * 2;
    const link = (word & 0x1) === 1;
    const targetAddress = wrap32(address + BigInt(displacement));
    if (bo32 === 2 || bo32 === 3) {
      const condition: PowerPcBranchCondition = bo32 === 2 ? "dnz" : "dz";
      return {
        isa_mode: "vle",
        encoding: "e_bc",
        length: 4,
        bytes: canonicalBytes,
        mnemonic: conditionMnemonic("e_b", condition, link),
        condition,
        sense: bo32 === 2 ? "ctr-nonzero" : "ctr-zero",
        cr_field: null,
        cr_bit: null,
        bo: bo32,
        bi: null,
        displacement,
        target_address: targetAddress,
        link,
      };
    }
    const crField = bi32 >>> 2;
    const crBitIndex = bi32 & 0x3;
    const condition =
      bo32 === 1 ? TRUE_CONDITIONS[crBitIndex]! : FALSE_CONDITIONS[crBitIndex]!;
    return {
      isa_mode: "vle",
      encoding: "e_bc",
      length: 4,
      bytes: canonicalBytes,
      mnemonic: conditionMnemonic("e_b", condition, link),
      condition,
      sense: bo32 === 1 ? "true" : "false",
      cr_field: crField,
      cr_bit: POWERPC_CR_BITS[crBitIndex]!,
      bo: bo32,
      bi: bi32,
      displacement,
      target_address: targetAddress,
      link,
    };
  }

  if (isaMode === "booke" && raw.length === 4) {
    const word =
      (((raw[0] ?? 0) << 24) |
        ((raw[1] ?? 0) << 16) |
        ((raw[2] ?? 0) << 8) |
        (raw[3] ?? 0)) >>>
      0;
    if (word >>> 26 !== 16) return null;
    const bo = (word >>> 21) & 0x1f;
    const bi = (word >>> 16) & 0x1f;
    const bd14 = signExtend((word >>> 2) & 0x3fff, 14);
    const displacement = bd14 * 4;
    const absolute = ((word >>> 1) & 0x1) === 1;
    const link = (word & 0x1) === 1;
    const targetAddress = absolute
      ? wrap32(BigInt(displacement))
      : wrap32(address + BigInt(displacement));
    const ignoreCr = (bo & 0x10) !== 0;
    const crTrue = (bo & 0x08) !== 0;
    const ignoreCtr = (bo & 0x04) !== 0;
    const ctrZero = (bo & 0x02) !== 0;
    if (ignoreCr && ignoreCtr) return null;
    if (ignoreCr) {
      const condition: PowerPcBranchCondition = ctrZero ? "dz" : "dnz";
      return {
        isa_mode: "booke",
        encoding: "bc",
        length: 4,
        bytes: canonicalBytes,
        mnemonic: conditionMnemonic("b", condition, link),
        condition,
        sense: ctrZero ? "ctr-zero" : "ctr-nonzero",
        cr_field: null,
        cr_bit: null,
        bo,
        bi: null,
        displacement,
        target_address: targetAddress,
        link,
      };
    }
    const crField = bi >>> 2;
    const crBitIndex = bi & 0x3;
    const condition: PowerPcBranchCondition = ignoreCtr
      ? crTrue
        ? TRUE_CONDITIONS[crBitIndex]!
        : FALSE_CONDITIONS[crBitIndex]!
      : ctrZero
        ? crTrue
          ? "dzt"
          : "dzf"
        : crTrue
          ? "dnzt"
          : "dnzf";
    return {
      isa_mode: "booke",
      encoding: "bc",
      length: 4,
      bytes: canonicalBytes,
      mnemonic: conditionMnemonic("b", condition, link),
      condition,
      sense: crTrue ? "true" : "false",
      cr_field: crField,
      cr_bit: POWERPC_CR_BITS[crBitIndex]!,
      bo,
      bi,
      displacement,
      target_address: targetAddress,
      link,
    };
  }

  return null;
};

const MNEMONIC_CONDITION_ALIASES: Readonly<
  Record<string, PowerPcBranchCondition>
> = {
  lt: "lt",
  gt: "gt",
  eq: "eq",
  so: "so",
  un: "so",
  ge: "ge",
  nl: "ge",
  le: "le",
  ng: "le",
  ne: "ne",
  ns: "ns",
  nu: "ns",
  dnz: "dnz",
  dz: "dz",
  dnzf: "dnzf",
  dnzt: "dnzt",
  dzf: "dzf",
  dzt: "dzt",
};

export const classifyPowerPcBranchMnemonic = (
  mnemonic: string | null | undefined,
): PowerPcBranchCondition | null => {
  if (mnemonic === undefined || mnemonic === null) return null;
  const trimmed = mnemonic.trim().toLowerCase();
  const withoutPrefix = trimmed.replace(/^(?:se_b|e_b|b)/u, "");
  if (withoutPrefix === trimmed) return null;
  const withoutHint = withoutPrefix.replace(/[+-]$/u, "");
  const direct = MNEMONIC_CONDITION_ALIASES[withoutHint];
  if (direct !== undefined) return direct;
  const withoutLinkOrAbs = withoutHint.replace(/(?:la|l|a)$/u, "");
  return MNEMONIC_CONDITION_ALIASES[withoutLinkOrAbs] ?? null;
};

const canonicalTargetAddress = (
  value: string | null | undefined,
): string | null => {
  if (value === undefined || value === null) return null;
  const trimmed = value.trim();
  if (!/^0x[0-9a-fA-F]{1,16}$/u.test(trimmed)) return null;
  return hexLiteral(BigInt(trimmed));
};

export const validatePowerPcBranchObservation = (input: {
  readonly address: string;
  readonly bytes: string;
  readonly isaMode: PowerPcIsaMode;
  readonly providerMnemonic: string | null;
  readonly providerTarget?: string | null;
}): PowerPcBranchValidation | null => {
  const isaDecode = decodePowerPcConditionalBranch(
    input.address,
    input.bytes,
    input.isaMode,
  );
  if (isaDecode === null) return null;
  const providerCondition = classifyPowerPcBranchMnemonic(
    input.providerMnemonic,
  );
  const providerTarget = canonicalTargetAddress(input.providerTarget);
  const disagreements: PowerPcBranchDisagreement[] = [];

  if (providerCondition !== null && providerCondition !== isaDecode.condition) {
    disagreements.push({
      field: "condition",
      provider_value: input.providerMnemonic ?? providerCondition,
      isa_value: isaDecode.mnemonic,
      reason: `Raw ${isaDecode.encoding} bytes ${isaDecode.bytes} encode BO=${isaDecode.bo}${isaDecode.bi === null ? "" : `, BI=${isaDecode.bi}`} (${isaDecode.mnemonic}, condition ${isaDecode.condition}), which disagrees with provider mnemonic ${input.providerMnemonic ?? providerCondition}; preserved without normalization.`,
    });
  }

  if (providerTarget !== null && providerTarget !== isaDecode.target_address) {
    disagreements.push({
      field: "target",
      provider_value: providerTarget,
      isa_value: isaDecode.target_address,
      reason: `Raw ${isaDecode.encoding} displacement ${isaDecode.displacement} from ${hexLiteral(BigInt(input.address))} targets ${isaDecode.target_address}, which disagrees with provider target ${providerTarget}; preserved without normalization.`,
    });
  }

  return {
    basis: "powerpc-isa-encoding",
    isa_decode: isaDecode,
    provider_mnemonic: input.providerMnemonic,
    provider_condition: providerCondition,
    provider_target: providerTarget,
    agreement:
      disagreements.length > 0
        ? "disagrees"
        : providerCondition === null
          ? "provider-unclassified"
          : "agrees",
    disagreements,
  };
};

export const comparePowerPcBranchProviders = (input: {
  readonly address: string;
  readonly bytes: string;
  readonly isaMode: PowerPcIsaMode;
  readonly observations: readonly PowerPcProviderBranchObservation[];
}): PowerPcBranchComparison | null => {
  const isaDecode = decodePowerPcConditionalBranch(
    input.address,
    input.bytes,
    input.isaMode,
  );
  if (isaDecode === null || input.observations.length === 0) return null;
  const canonicalAddress = hexLiteral(BigInt(input.address));
  const providers = input.observations.map((observation) => {
    const validated = validatePowerPcBranchObservation({
      address: canonicalAddress,
      bytes: input.bytes,
      isaMode: input.isaMode,
      providerMnemonic: observation.mnemonic,
      providerTarget: observation.targetAddress ?? null,
    })!;
    return {
      provider: observation.provider,
      provider_version: observation.providerVersion ?? null,
      mnemonic: observation.mnemonic,
      raw_disassembly: observation.rawDisassembly ?? null,
      condition: validated.provider_condition,
      target_address: validated.provider_target,
      isa_agreement: validated.agreement,
      disagreements: validated.disagreements,
    };
  });

  const distinctConditions = new Set(
    providers
      .map((item) => item.condition)
      .filter(
        (condition): condition is PowerPcBranchCondition => condition !== null,
      ),
  );
  const distinctTargets = new Set(
    providers
      .map((item) => item.target_address)
      .filter((target): target is string => target !== null),
  );
  const disagreementSummary: string[] = [];
  if (distinctConditions.size > 1) {
    const pairs = providers
      .map((item) => `${item.provider}=${item.mnemonic}`)
      .join(", ");
    disagreementSummary.push(
      `Providers disagree on conditional branch sense at ${canonicalAddress} (${isaDecode.bytes}): ${pairs}; PowerPC ISA ${isaDecode.encoding} decodes ${isaDecode.mnemonic}.`,
    );
  }
  if (distinctTargets.size > 1) {
    const pairs = providers
      .map((item) => `${item.provider}=${item.target_address ?? "unavailable"}`)
      .join(", ");
    disagreementSummary.push(
      `Providers disagree on branch target at ${canonicalAddress} (${isaDecode.bytes}): ${pairs}; PowerPC ISA ${isaDecode.encoding} targets ${isaDecode.target_address}.`,
    );
  }
  for (const item of providers) {
    for (const conflict of item.disagreements) {
      disagreementSummary.push(`${item.provider}: ${conflict.reason}`);
    }
  }

  return {
    address: canonicalAddress,
    bytes: isaDecode.bytes,
    isa_decode: isaDecode,
    providers,
    providers_agree: distinctConditions.size <= 1 && distinctTargets.size <= 1,
    disagreement_summary: disagreementSummary,
  };
};
