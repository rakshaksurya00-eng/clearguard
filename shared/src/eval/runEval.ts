import { runChannelEvaluation } from './evaluate.js';

const report = runChannelEvaluation();
console.log(JSON.stringify(report, null, 2));
