import type { Blueprint } from "../schema/blueprint.js";
import type { ExtractedItem } from "../engine/extractor.js";
import type { LlmTransportFn } from "./llm-synthesizer.js";
import type { KnownRun, RepairOptions, RepairSession } from "./repair.js";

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
  /** What the action returned when it last worked. With it the same list is found again, or nothing is changed. */
  known?: KnownRun;
  /** The saved sign-in the action runs with, so that its pages are read as the person sees them. */
  session?: RepairSession;
  /** Finishes a repair that is not possible without a model. */
  askModel?: RepairOptions["askModel"];
  /** Whether pages may be opened in a browser (default true). */
  browser?: boolean;
  deadlineAt?: number;
}

export interface HealResult {
  ok: boolean;
  repairedBlueprint?: Blueprint;
  items: ExtractedItem[];
  summary: string;
  llmTokensUsed: number;
  /** `items` belong to the remembered inputs, not to the ones of this run. */
  itemsAreForKnownRun?: boolean;
  signedOut?: boolean;
  /** An agent or a model named the page the new version reads. */
  isPointedAt?: boolean;
  /** Good for this answer, but these fields were not found again, so it does not replace the saved action. */
  notFoundAgain?: string[];
  /** The site is busy or refuses; the action itself may be fine. */
  noAnswer?: boolean;
  /** The saved action still works where it was right before, or the page is gone. Nothing takes its place. */
  isNotBroken?: boolean;
  /** All that the new version returned for the remembered inputs. By that it is decided whether it takes the place of the old one. */
  proof?: ExtractedItem[];
}
