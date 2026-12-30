import { z } from "zod";

const armMProfile = <Label extends string>(label: Label) =>
  ({
    architecture: "arm",
    label,
    isaMode: "thumb",
    vectorTable: true,
  }) as const;

const powerPcE200Profile = <
  Label extends string,
  IsaMode extends "vle" | "booke",
>(
  label: Label,
  isaMode: IsaMode,
) =>
  ({
    architecture: "powerpc",
    label,
    isaMode,
    vectorTable: false,
  }) as const;

export const ARCHITECTURE_VARIANTS = {
  "armv6-m": armMProfile("ARMv6-M"),
  "armv7-m": armMProfile("ARMv7-M"),
  "armv7e-m": armMProfile("ARMv7E-M"),
  "armv8-m.base": armMProfile("ARMv8-M Baseline"),
  "armv8-m.main": armMProfile("ARMv8-M Mainline"),
  "armv8.1-m.main": armMProfile("ARMv8.1-M Mainline"),
  "e200-vle": powerPcE200Profile("PowerPC e200 (VLE)", "vle"),
  "e200-booke": powerPcE200Profile("PowerPC e200 (Book E)", "booke"),
} as const satisfies Record<
  string,
  {
    readonly architecture: "arm" | "powerpc";
    readonly label: string;
    readonly isaMode: "thumb" | "vle" | "booke";
    readonly vectorTable: boolean;
  }
>;

export type ArchitectureVariant = keyof typeof ARCHITECTURE_VARIANTS;

export const ARM_M_PROFILE_VARIANT_NAMES = [
  "armv6-m",
  "armv7-m",
  "armv7e-m",
  "armv8-m.base",
  "armv8-m.main",
  "armv8.1-m.main",
] as const satisfies readonly ArchitectureVariant[];
export type ArmMProfileVariant = (typeof ARM_M_PROFILE_VARIANT_NAMES)[number];

export const POWERPC_E200_VARIANTS = ["e200-vle", "e200-booke"] as const;
export type PowerPcE200Variant = (typeof POWERPC_E200_VARIANTS)[number];

export const isPowerPcE200Variant = (
  variant: ArchitectureVariant | undefined,
): variant is PowerPcE200Variant =>
  variant === "e200-vle" || variant === "e200-booke";

export const POWERPC_ISA_MODES = ["vle", "booke"] as const;
export type PowerPcIsaMode = (typeof POWERPC_ISA_MODES)[number];
export const powerPcIsaModeSchema = z.enum(POWERPC_ISA_MODES);

export const ARCHITECTURE_VARIANT_NAMES = Object.keys(
  ARCHITECTURE_VARIANTS,
) as [ArchitectureVariant, ...ArchitectureVariant[]];

export const architectureVariantSchema = z.enum(ARCHITECTURE_VARIANT_NAMES);

export type RawEntryIsaMode =
  (typeof ARCHITECTURE_VARIANTS)[ArchitectureVariant]["isaMode"];

export const architectureVariantRow = (name: unknown) => {
  const parsed = architectureVariantSchema.safeParse(name);
  return parsed.success
    ? { name: parsed.data, ...ARCHITECTURE_VARIANTS[parsed.data] }
    : undefined;
};

export const RAW_ENTRY_ISA_MODES = [
  "thumb",
  "vle",
  "booke",
] as const satisfies readonly RawEntryIsaMode[];

export const RAW_ENTRY_ROLES = ["entry", "reset"] as const;

export const RAW_ENTRY_BASES = ["caller", "vector-table"] as const;
