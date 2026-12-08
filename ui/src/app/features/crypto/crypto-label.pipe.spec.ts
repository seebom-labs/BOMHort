import { CryptoLabelPipe } from './crypto-label.pipe';

describe('CryptoLabelPipe', () => {
  const pipe = new CryptoLabelPipe();

  it('uses human-readable classifications without implying readiness', () => {
    expect(pipe.transform('quantum_vulnerable')).toBe('Quantum-vulnerable public-key');
    expect(pipe.transform('pqc')).toBe('Post-quantum algorithm');
    expect(pipe.transform('catalogued_capability')).toBe('Catalogued capability');
    expect(pipe.transform('unknown')).toBe('Unknown or other');
  });

  it('keeps new server values readable without assigning a classification', () => {
    expect(pipe.transform('not_yet_reviewed')).toBe('not yet reviewed');
    expect(pipe.transform('pkg:conan/openssl')).toBe('pkg:conan/openssl');
  });
});
