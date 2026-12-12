import { describe, expect, it } from 'vitest';
import { formatScriptType, formatUsdApprox } from '../lib/format';

describe('exposure formatters', () => {
  it('uses own labels and uppercases inherited-property-looking script ids', () => {
    expect(formatScriptType('constructor')).toBe('CONSTRUCTOR');
    expect(formatScriptType('toString')).toBe('TOSTRING');
    expect(formatScriptType('__proto__')).toBe('__PROTO__');
    expect(formatScriptType('p2pkh')).toBe('P2PKH');
  });

  it('promotes rounded USD values to the next unit without changing decimal rules', () => {
    const usdPerBtc = 100_000;
    expect(formatUsdApprox(999_950_000_000n, usdPerBtc)).toBe('$1.0 billion');
    expect(formatUsdApprox(999_500_000_000_000n, usdPerBtc)).toBe('$1.00 trillion');
    expect(formatUsdApprox(999_000_000_000n, usdPerBtc)).toBe('$999 million');
    expect(formatUsdApprox(1_500_000_000n, usdPerBtc)).toBe('$1.5 million');
  });
});
