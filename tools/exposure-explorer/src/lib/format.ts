import type { DisclosureSource, ExposureLevel, ScriptType } from '../types/census';

const SATS_PER_BTC = 100_000_000n;

export const LEVEL_LABELS: Record<ExposureLevel, string> = {
  EXPOSED_AT_REST: 'Exposed at Rest',
  EXPOSED_ON_SPEND: 'Exposed on Spend',
  NOT_EXPOSED: 'Not Exposed',
  UNDETERMINED: 'Undetermined',
};

export const LEVEL_SHORT_CODES: Record<ExposureLevel, string> = {
  EXPOSED_AT_REST: 'REST',
  EXPOSED_ON_SPEND: 'SPEND',
  NOT_EXPOSED: 'SAFE',
  UNDETERMINED: 'UNK',
};

export const LEVEL_COLORS: Record<ExposureLevel, string> = {
  EXPOSED_AT_REST: '#e05252',
  EXPOSED_ON_SPEND: '#e59f28',
  NOT_EXPOSED: '#23a679',
  UNDETERMINED: '#7289a8',
};

export const LEVEL_DESCRIPTIONS: Record<ExposureLevel, string> = {
  EXPOSED_AT_REST:
    'Public key is already published on-chain (directly in output script or via prior spend/disclosure history) and vulnerable to key-recovery without waiting for a spend.',
  EXPOSED_ON_SPEND:
    'Hash-committed output with no known prior public-key disclosure; its public key will be exposed in the mempool and chain when spent.',
  NOT_EXPOSED:
    'Script construct whose security under BIP 362 draft does not rely on ECDSA/Schnorr secp256k1 key disclosure (none in pre-BIP-360 v0.8.0 active types).',
  UNDETERMINED:
    'Cannot be classified with confidence due to missing historical spend/disclosure evidence (e.g., snapshot-only runs) or unrecognized/invalid key structure.',
};

export const SCRIPT_TYPE_LABELS: Record<string, string> = {
  p2pk: 'P2PK',
  bare_multisig: 'Bare Multisig',
  p2pkh: 'P2PKH',
  p2wpkh: 'P2WPKH',
  p2sh: 'P2SH',
  p2wsh: 'P2WSH',
  p2tr: 'P2TR',
  p2mr: 'P2MR',
  other: 'Other / Nonstandard',
};

export const SOURCE_LABELS: Record<DisclosureSource, string> = {
  direct: 'Direct in Script',
  historical: 'Historical Chain Evidence',
  none: 'No Disclosure Found',
};

export function formatScriptType(scriptType: ScriptType): string {
  return SCRIPT_TYPE_LABELS[scriptType] ?? scriptType.toUpperCase();
}

export function formatInteger(value: bigint): string {
  const sign = value < 0n ? '-' : '';
  const digits = (value < 0n ? -value : value).toString();
  return sign + digits.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

export function formatBtcExact(sats: bigint): string {
  const sign = sats < 0n ? '-' : '';
  const abs = sats < 0n ? -sats : sats;
  const whole = abs / SATS_PER_BTC;
  const frac = (abs % SATS_PER_BTC).toString().padStart(8, '0');
  return `${sign}${formatInteger(whole)}.${frac} BTC`;
}

export function formatBtcCompact(sats: bigint): string {
  const sign = sats < 0n ? '-' : '';
  const abs = sats < 0n ? -sats : sats;
  const whole = abs / SATS_PER_BTC;
  const frac = Number(abs % SATS_PER_BTC) / 1e8;
  if (whole >= 1_000_000n) {
    return `${sign}${(Number(whole) / 1_000_000).toFixed(2)}M BTC`;
  }
  if (whole >= 1_000n) {
    return `${sign}${formatInteger(whole)} BTC`;
  }
  const combined = Number(whole) + frac;
  return `${sign}${combined.toFixed(4)} BTC`;
}

export function formatRatioPercent(part: bigint, total: bigint): string {
  if (total <= 0n) {
    return '0.00%';
  }
  // Fixed-point 0.01% basis points using integer arithmetic before display.
  const bps = (part * 10_000n + total / 2n) / total;
  const pctWhole = bps / 100n;
  const pctFrac = (bps % 100n).toString().padStart(2, '0');
  return `${pctWhole}.${pctFrac}%`;
}

export function shortHash(hash: string, head = 10, tail = 8): string {
  if (hash.length <= head + tail + 3) {
    return hash;
  }
  return `${hash.slice(0, head)}...${hash.slice(-tail)}`;
}
