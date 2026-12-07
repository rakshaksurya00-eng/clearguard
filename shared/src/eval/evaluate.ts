import { evaluateCheck } from '../detection/engine.js';
import type { Channel, ChannelMetrics } from '../schemas.js';
import { LABELED_EVAL_DATASET, type LabeledEvalCase } from './dataset.js';

export interface EvaluationReport {
  evaluatedAt: string;
  totalCases: number;
  channels: ChannelMetrics[];
  overallRecall: number;
  overallFalsePositiveRate: number;
  misclassifiedIds: string[];
}

export function runChannelEvaluation(cases: LabeledEvalCase[] = LABELED_EVAL_DATASET): EvaluationReport {
  const channels: Channel[] = ['sms', 'email', 'social', 'url', 'call'];
  const misclassifiedIds: string[] = [];

  const channelMetrics: ChannelMetrics[] = channels.map((channel) => {
    const group = cases.filter((c) => c.channel === channel);
    let scamCases = 0;
    let benignCases = 0;
    let truePositives = 0;
    let falseNegatives = 0;
    let falsePositives = 0;
    let trueNegatives = 0;
    let unableToDetermineScams = 0;
    let unableToDetermineBenign = 0;

    for (const item of group) {
      const result = evaluateCheck({
        channel: item.channel,
        content: item.input.content,
        sender: item.input.sender,
        subject: item.input.subject,
        attachmentNames: item.input.attachmentNames,
        phoneNumber: item.input.phoneNumber,
        callContext: item.input.callContext,
        region: 'IN',
        allowRemoteLookup: false,
        demoMode: false,
      });

      const predictedFlagged = result.riskLevel === 'high' || result.riskLevel === 'medium';

      if (item.label === 'scam') {
        scamCases += 1;
        if (predictedFlagged) {
          truePositives += 1;
        } else {
          falseNegatives += 1;
          misclassifiedIds.push(item.id);
          if (result.riskLevel === 'unable_to_determine') {
            unableToDetermineScams += 1;
          }
        }
      } else {
        benignCases += 1;
        if (predictedFlagged) {
          falsePositives += 1;
          misclassifiedIds.push(item.id);
        } else {
          trueNegatives += 1;
          if (result.riskLevel === 'unable_to_determine') {
            unableToDetermineBenign += 1;
          }
        }
      }
    }

    const recallRate = scamCases > 0 ? Number((truePositives / scamCases).toFixed(4)) : 0;
    const falsePositiveRate = benignCases > 0 ? Number((falsePositives / benignCases).toFixed(4)) : 0;

    return {
      channel,
      totalCases: group.length,
      scamCases,
      benignCases,
      truePositives,
      falseNegatives,
      falsePositives,
      trueNegatives,
      unableToDetermineScams,
      unableToDetermineBenign,
      recallRate,
      falsePositiveRate,
    };
  });

  const totalScams = channelMetrics.reduce((acc, m) => acc + m.scamCases, 0);
  const totalTp = channelMetrics.reduce((acc, m) => acc + m.truePositives, 0);
  const totalBenign = channelMetrics.reduce((acc, m) => acc + m.benignCases, 0);
  const totalFp = channelMetrics.reduce((acc, m) => acc + m.falsePositives, 0);

  return {
    evaluatedAt: new Date().toISOString(),
    totalCases: cases.length,
    channels: channelMetrics,
    overallRecall: totalScams > 0 ? Number((totalTp / totalScams).toFixed(4)) : 0,
    overallFalsePositiveRate: totalBenign > 0 ? Number((totalFp / totalBenign).toFixed(4)) : 0,
    misclassifiedIds,
  };
}
