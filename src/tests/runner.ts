// dnsMock must be the very first import so dns.resolveTxt is patched
// before any authentication service module is loaded.
import './dnsMock.js';
import { runTests as runSPFTests } from './spf.test.js';
import { runTests as runDKIMTests } from './dkim.test.js';
import { runTests as runBodyTests } from './bodyAnalysis.test.js';
import { runTests as runEnsembleTests } from './ensemble.test.js';

interface Suite {
  name: string;
  run: () => void | Promise<void>;
}

const suites: Suite[] = [
  { name: 'SPF', run: runSPFTests },
  { name: 'DKIM', run: runDKIMTests },
  { name: 'Body Analysis', run: runBodyTests },
  { name: 'Ensemble', run: runEnsembleTests },
];

async function main(): Promise<void> {
  console.log('Running SentinelX Tests...\n');

  let passed = 0;
  let failed = 0;

  for (const suite of suites) {
    try {
      await suite.run();
      passed++;
    } catch {
      // Individual test failures are already logged inside each suite.
      // Count the suite as failed.
      failed++;
    }
    console.log();
  }

  console.log('─'.repeat(40));
  console.log(`Results: ${passed} suite(s) passed, ${failed} suite(s) failed`);
  console.log('─'.repeat(40));

  process.exit(failed > 0 ? 1 : 0);
}

main();
