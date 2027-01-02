// webrail public SDK exports
export * from "./schema/blueprint.js";
export * from "./registry/store.js";
export * from "./registry/remote-client.js";
export * from "./engine/http-client.js";
export * from "./engine/singleflight.js";
export {
  HONEST_BOT_UA,
  ByteBudget,
  safeSlicePrefix,
  sanitizePublicUrlForOutput,
  assertSafePublicUrlSync as assertSafePinnedPublicUrlSync,
  assertSafePublicUrlWithIps as assertSafePinnedPublicUrlWithIps,
  makeTimeoutError,
  normalizeRobotsComponent,
  matchRobotsPattern,
  parseRobotsTxt,
  clearRobotsCache,
  checkRobotsAllowed,
  fetchPinnedPublicHttp,
  getRegistrableSite,
  isSameFirstPartySite,
  hasEmbeddedStructuredState,
  extractHtmlRenderingEvidence,
  classifyPageRendering,
  classifyHtmlDocumentRendering,
  computeMedian,
  estimateTokens,
  type ByteBudgetReservation,
  type ByteBudgetOptions,
  type PublicUrlCheckOptions,
  type VerifiedPinnedUrl,
  type RobotsPolicy,
  type CheckRobotsOptions,
  type CheckRobotsResult,
  type RedirectCallbackContext,
  type PinnedPublicHttpOptions,
  type PinnedPublicHttpResponse,
  type HtmlRenderingEvidence,
  type RenderingClassification,
} from "./engine/public-fetch.js";
export * from "./engine/page-state.js";
export * from "./engine/binary-download.js";
export * from "./engine/extractor.js";
export * from "./engine/dom-runner.js";
export * from "./engine/cdp-fallback.js";
export * from "./engine/act-session.js";
export * from "./engine/vcr.js";
export * from "./engine/write-guard.js";
export * from "./engine/flight-recorder.js";
export * from "./engine/runtime-hook.js";
export * from "./engine/totp.js";
export * from "./engine/session-manager.js";
export * from "./engine/runner.js";
export * from "./policy/policy-engine.js";
export * from "./vault/local-vault.js";
export * from "./canonical/interfaces.js";
export * from "./lockfile/lock-and-codegen.js";
export * from "./lockfile/promoter.js";
export * from "./lockfile/typed-client.js";
export {
  computeAgentReadinessGrade,
  formatAgentReportCardText,
  renderAgentReportCardSvg,
  computeSavingsReceiptMetrics,
  renderSavingsReceiptSvg,
  formatSavingsReceiptText,
  isPrivateOrInternalReplayTarget,
  inspectSerializedForSecrets,
  validatePublicReplayExport,
  exportVerifiedPublicReplay,
  renderPublicReplayHtml,
  escapeXml,
  escapeHtml,
  shellQuoteSafe,
  type AgentReadinessGradeLetter,
  type AgentReadinessInput,
  type AgentReadinessReport,
  type SavingsReceiptMetrics,
  type ReplayShareErrorCode,
  type ReplayShareValidationResult,
  type PublicReplaySavings,
  type PublicReplayGradeSummary,
  type PublicReplayHighlight,
  type PublicReplayTraceDto,
  type PublicReplayPrivacyProof,
  type PublicReplayExportSuccess,
  type PublicReplayExportFailure,
  type PublicReplayExportResult,
} from "./share/report-card.js";
export * from "./config/local-stats.js";
export {
  getWatchInBrowserPreference,
  setWatchInBrowserPreference,
} from "./config/user-config.js";
export * from "./compiler/action-bot.js";
export * from "./compiler/diff-infer.js";
export * from "./compiler/html-infer.js";
export * from "./compiler/chain-compiler.js";
export * from "./compiler/tier15-discovery.js";
export * from "./compiler/llm-synthesizer.js";
export * from "./compiler/recorder.js";
export * from "./compiler/shopify-template.js";
export * from "./adapter/playwright-dropin.js";
export * from "./server/local-sidecar.js";
export { allTold, talkToOurAi, type OurAiTalk } from "./box/ask-ours.js";
export type { Repair } from "./box/fixed-for-us.js";
export { createWebRailMcpServer } from "./mcp/server.js";
export {
  createPlaywrightDropInMcpServer,
  startPlaywrightDropInStdioServer,
  type PlaywrightDropInOptions,
  type PlaywrightDropInServerHandle,
} from "./mcp/playwright-dropin-server.js";
