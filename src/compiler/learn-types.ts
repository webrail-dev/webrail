import type { Blueprint } from "../schema/blueprint.js";
import type { ExtractedItem } from "../engine/extractor.js";

export interface LearnOptions {
  url: string;
  domain?: string;
  intent: string;
  queryParamName?: string;
  querySampleValue?: string;
  requiredFields?: string[];
  limit?: number;
}

export interface LearnResult {
  ok: boolean;
  blueprint?: Blueprint;
  items: ExtractedItem[];
  tier1Verified: boolean;
  summary: string;
  llmTokensUsed: number;
}

export interface HealResult {
  ok: boolean;
  repairedBlueprint?: Blueprint;
  items: ExtractedItem[];
  summary: string;
  llmTokensUsed: number;
}
