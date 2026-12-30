import { describe, expect, it } from "vitest";

import {
  classifyPowerPcBranchMnemonic,
  comparePowerPcBranchProviders,
  decodePowerPcConditionalBranch,
  validatePowerPcBranchObservation,
} from "./powerpcVleBranch.js";

describe("PowerPC VLE se_bc conditional branch decoding", () => {
  it("decodes e20a at 0x65e68 as se_bne targeting 0x65e7c", () => {
    expect(decodePowerPcConditionalBranch("0x65e68", "e20a", "vle")).toEqual({
      isa_mode: "vle",
      encoding: "se_bc",
      length: 2,
      bytes: "e20a",
      mnemonic: "se_bne",
      condition: "ne",
      sense: "false",
      cr_field: 0,
      cr_bit: "eq",
      bo: 0,
      bi: 2,
      displacement: 20,
      target_address: "0x65e7c",
      link: false,
    });
  });

  it("decodes e207 at 0x65f24 as se_bne targeting 0x65f32", () => {
    expect(decodePowerPcConditionalBranch("0x65f24", "e207", "vle")).toEqual({
      isa_mode: "vle",
      encoding: "se_bc",
      length: 2,
      bytes: "e207",
      mnemonic: "se_bne",
      condition: "ne",
      sense: "false",
      cr_field: 0,
      cr_bit: "eq",
      bo: 0,
      bi: 2,
      displacement: 14,
      target_address: "0x65f32",
      link: false,
    });
  });

  it.each([
    ["e004", "se_bge", "ge", "false", "lt", 0, 0, 8, "0x1008"],
    ["e104", "se_ble", "le", "false", "gt", 0, 1, 8, "0x1008"],
    ["e204", "se_bne", "ne", "false", "eq", 0, 2, 8, "0x1008"],
    ["e304", "se_bns", "ns", "false", "so", 0, 3, 8, "0x1008"],
    ["e404", "se_blt", "lt", "true", "lt", 1, 0, 8, "0x1008"],
    ["e504", "se_bgt", "gt", "true", "gt", 1, 1, 8, "0x1008"],
    ["e604", "se_beq", "eq", "true", "eq", 1, 2, 8, "0x1008"],
    ["e704", "se_bso", "so", "true", "so", 1, 3, 8, "0x1008"],
  ] as const)(
    "decodes all 8 se_bc (BO16, BI16) encodings: %s -> %s",
    (hex, mnemonic, condition, sense, crBit, bo, bi, displacement, target) => {
      expect(decodePowerPcConditionalBranch("0x1000", hex, "vle")).toEqual({
        isa_mode: "vle",
        encoding: "se_bc",
        length: 2,
        bytes: hex,
        mnemonic,
        condition,
        sense,
        cr_field: 0,
        cr_bit: crBit,
        bo,
        bi,
        displacement,
        target_address: target,
        link: false,
      });
    },
  );

  it("sign-extends negative BD8 displacements and wraps in 32-bit address space", () => {
    expect(decodePowerPcConditionalBranch("0x65e68", "e2fe", "vle")).toEqual(
      expect.objectContaining({
        mnemonic: "se_bne",
        displacement: -4,
        target_address: "0x65e64",
      }),
    );
    expect(decodePowerPcConditionalBranch("0x2", "e6fe", "vle")).toEqual(
      expect.objectContaining({
        mnemonic: "se_beq",
        displacement: -4,
        target_address: "0xfffffffe",
      }),
    );
  });
});

describe("PowerPC VLE e_bc and Book E bc conditional branch decoding", () => {
  it("decodes 32-bit VLE e_bc and e_bcl encodings", () => {
    expect(
      decodePowerPcConditionalBranch("0x65e68", "7a02000a", "vle"),
    ).toEqual({
      isa_mode: "vle",
      encoding: "e_bc",
      length: 4,
      bytes: "7a02000a",
      mnemonic: "e_bne",
      condition: "ne",
      sense: "false",
      cr_field: 0,
      cr_bit: "eq",
      bo: 0,
      bi: 2,
      displacement: 10,
      target_address: "0x65e72",
      link: false,
    });
    expect(
      decodePowerPcConditionalBranch("0x65e68", "7a16000b", "vle"),
    ).toEqual({
      isa_mode: "vle",
      encoding: "e_bc",
      length: 4,
      bytes: "7a16000b",
      mnemonic: "e_beql",
      condition: "eq",
      sense: "true",
      cr_field: 1,
      cr_bit: "eq",
      bo: 1,
      bi: 6,
      displacement: 10,
      target_address: "0x65e72",
      link: true,
    });
    expect(
      decodePowerPcConditionalBranch("0x65e68", "7a20fffc", "vle"),
    ).toEqual({
      isa_mode: "vle",
      encoding: "e_bc",
      length: 4,
      bytes: "7a20fffc",
      mnemonic: "e_bdnz",
      condition: "dnz",
      sense: "ctr-nonzero",
      cr_field: null,
      cr_bit: null,
      bo: 2,
      bi: null,
      displacement: -4,
      target_address: "0x65e64",
      link: false,
    });
  });

  it("decodes 32-bit classic Book E bc conditional branches", () => {
    expect(
      decodePowerPcConditionalBranch("0x1000", "40820010", "booke"),
    ).toEqual({
      isa_mode: "booke",
      encoding: "bc",
      length: 4,
      bytes: "40820010",
      mnemonic: "bne",
      condition: "ne",
      sense: "false",
      cr_field: 0,
      cr_bit: "eq",
      bo: 4,
      bi: 2,
      displacement: 16,
      target_address: "0x1010",
      link: false,
    });
    expect(
      decodePowerPcConditionalBranch("0x1000", "41820011", "booke"),
    ).toEqual({
      isa_mode: "booke",
      encoding: "bc",
      length: 4,
      bytes: "41820011",
      mnemonic: "beql",
      condition: "eq",
      sense: "true",
      cr_field: 0,
      cr_bit: "eq",
      bo: 12,
      bi: 2,
      displacement: 16,
      target_address: "0x1010",
      link: true,
    });
  });

  it("classifies extended PowerPC branch mnemonics and aliases", () => {
    expect(classifyPowerPcBranchMnemonic("se_bne")).toBe("ne");
    expect(classifyPowerPcBranchMnemonic("se_beq")).toBe("eq");
    expect(classifyPowerPcBranchMnemonic("e_bnl")).toBe("ge");
    expect(classifyPowerPcBranchMnemonic("e_bngl")).toBe("le");
    expect(classifyPowerPcBranchMnemonic("bne+")).toBe("ne");
    expect(classifyPowerPcBranchMnemonic("se_blr")).toBeNull();
  });
});

describe("PowerPC VLE conditional branch disagreement preservation", () => {
  it("preserves Rizin se_beq versus Ghidra se_bne disagreement for e20a at 0x65e68", () => {
    const comparison = comparePowerPcBranchProviders({
      address: "0x65e68",
      bytes: "e20a",
      isaMode: "vle",
      observations: [
        {
          provider: "rizin",
          providerVersion: "0.9.1",
          mnemonic: "se_beq",
          rawDisassembly: "se_beq 0x65e7c",
          targetAddress: "0x65e7c",
        },
        {
          provider: "ghidra",
          providerVersion: "12.2",
          mnemonic: "se_bne",
          rawDisassembly: "se_bne 0x00065e7c",
          targetAddress: "0x65e7c",
        },
      ],
    });
    expect(comparison).not.toBeNull();
    expect(comparison!.providers_agree).toBe(false);
    expect(comparison!.isa_decode.mnemonic).toBe("se_bne");
    expect(comparison!.isa_decode.target_address).toBe("0x65e7c");
    expect(comparison!.providers[0]).toMatchObject({
      provider: "rizin",
      provider_version: "0.9.1",
      mnemonic: "se_beq",
      condition: "eq",
      target_address: "0x65e7c",
      isa_agreement: "disagrees",
      disagreements: [
        expect.objectContaining({
          field: "condition",
          provider_value: "se_beq",
          isa_value: "se_bne",
        }),
      ],
    });
    expect(comparison!.providers[1]).toMatchObject({
      provider: "ghidra",
      provider_version: "12.2",
      mnemonic: "se_bne",
      condition: "ne",
      target_address: "0x65e7c",
      isa_agreement: "agrees",
      disagreements: [],
    });
    expect(comparison!.disagreement_summary.length).toBeGreaterThanOrEqual(2);
  });

  it("preserves Rizin se_beq versus Ghidra se_bne disagreement for e207 at 0x65f24", () => {
    const comparison = comparePowerPcBranchProviders({
      address: "0x65f24",
      bytes: "e207",
      isaMode: "vle",
      observations: [
        {
          provider: "rizin",
          providerVersion: "0.9.1",
          mnemonic: "se_beq",
          rawDisassembly: "se_beq 0x65f32",
          targetAddress: "0x65f32",
        },
        {
          provider: "ghidra",
          providerVersion: "12.2",
          mnemonic: "se_bne",
          rawDisassembly: "se_bne 0x00065f32",
          targetAddress: "0x65f32",
        },
      ],
    });
    expect(comparison).not.toBeNull();
    expect(comparison!.providers_agree).toBe(false);
    expect(comparison!.isa_decode.mnemonic).toBe("se_bne");
    expect(comparison!.isa_decode.target_address).toBe("0x65f32");
    expect(comparison!.providers[0]?.mnemonic).toBe("se_beq");
    expect(comparison!.providers[0]?.isa_agreement).toBe("disagrees");
    expect(comparison!.providers[1]?.mnemonic).toBe("se_bne");
    expect(comparison!.providers[1]?.isa_agreement).toBe("agrees");
  });

  it("flags both condition and target disagreements without rewriting provider fields", () => {
    const validated = validatePowerPcBranchObservation({
      address: "0x65e68",
      bytes: "e20a",
      isaMode: "vle",
      providerMnemonic: "se_beq",
      providerTarget: "0x65e72",
    });
    expect(validated).toMatchObject({
      agreement: "disagrees",
      provider_mnemonic: "se_beq",
      provider_condition: "eq",
      provider_target: "0x65e72",
      disagreements: [
        expect.objectContaining({
          field: "condition",
          provider_value: "se_beq",
          isa_value: "se_bne",
        }),
        expect.objectContaining({
          field: "target",
          provider_value: "0x65e72",
          isa_value: "0x65e7c",
        }),
      ],
    });
  });
});
