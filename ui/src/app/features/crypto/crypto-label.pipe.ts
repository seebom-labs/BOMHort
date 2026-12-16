import { Pipe, PipeTransform } from '@angular/core';

const labels: Record<string, string> = {
  quantum_vulnerable: 'Quantum-vulnerable public-key',
  quantum_reduced: 'Reduced quantum margin',
  pqc: 'Post-quantum algorithm',
  hybrid: 'Hybrid algorithm',
  unknown: 'Unknown or other',
  catalogued_capability: 'Catalogued capability',
  no_catalogued_capability: 'No catalogued capability',
  not_established: 'Not established',
  violation: 'Violation',
  warning: 'Warning',
  allowed: 'Allowed',
};

@Pipe({ name: 'cryptoLabel', standalone: true })
export class CryptoLabelPipe implements PipeTransform {
  transform(value: string): string {
    return labels[value] ?? value.replace(/_/g, ' ');
  }
}
