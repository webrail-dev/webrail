import type { Blueprint } from "../schema/blueprint.js";
import type { ExtractedItem } from "../engine/extractor.js";
import type { LlmTransportFn } from "./llm-synthesizer.js";

/**
 * Lightweight role/href cue captured alongside visible rendered DOM text during Run 1
 * to guide deterministic 0-LLM-token DOM-to-JSON cross-matching.
 */
export interface DomTextCue {
  text: string;
  role?: "heading" | "link" | "item" | "cell" | "card" | "text";
  href?: string;
}

/**
 * Optional recorded-session inference context passed from Run 1 browser capture into
 * deterministic JSON array selection and semantic field alignment.
 */
export interface RecordedInferenceContext {
  /** Bounded, deduplicated, secret/PCI-scrubbed visible DOM text samples from the live page. */
  visibleTextSamples?: string[];
  /** Optional lightweight DOM role/href cues paired with visible text samples. */
  visibleDomCues?: DomTextCue[];
}

export interface LearnOptions {
  url: string;
  domain?: string;
  intent: string;
  queryParamName?: string;
  querySampleValue?: string;
  requiredFields?: string[];
  limit?: number;
  allowLlmAssist?: boolean;
  allowLocalhost?: boolean;
  private?: boolean;
  offline?: boolean;
  llmCall?: LlmTransportFn;
  /** Optional bounded visible DOM text samples for 0-LLM-token DOM-to-JSON cross-matching. */
  visibleTextSamples?: string[];
}

export interface LearnResult {
  ok: boolean;
  blueprint?: Blueprint;
  items: ExtractedItem[];
  tier1Verified: boolean;
  summary: string;
  llmTokensUsed: number;
}

export interface HealOptions {
  allowLlmAssist?: boolean;
  allowLocalhost?: boolean;
  llmCall?: LlmTransportFn;
  cdpUrl?: string;
  reuseExistingPage?: boolean;
  useProfile?: boolean;
  allowAuthenticatedDomMutation?: boolean;
  offline?: boolean;
}

export interface HealResult {
  ok: boolean;
  repairedBlueprint?: Blueprint;
  items: ExtractedItem[];
  summary: string;
  llmTokensUsed: number;
}
