import { z } from "zod";
import { MAX_CUSTOM_METRICS } from "../limits.js";

export const CustomCounterMetricSummarySchema = z.object({
  type: z.literal("counter"),
  count: z.number(),
  rate: z.number(),
  isTime: z.boolean().optional(),
});

export const CustomRateMetricSummarySchema = z.object({
  type: z.literal("rate"),
  passes: z.number().int().nonnegative(),
  fails: z.number().int().nonnegative(),
  rate: z.number().min(0).max(1),
  isTime: z.boolean().optional(),
});

export const CustomTrendMetricSummarySchema = z.object({
  type: z.literal("trend"),
  count: z.number().int().nonnegative(),
  min: z.number(),
  avg: z.number(),
  med: z.number(),
  p90: z.number(),
  p95: z.number(),
  p99: z.number(),
  max: z.number(),
  isTime: z.boolean().optional(),
});

export const CustomGaugeMetricSummarySchema = z.object({
  type: z.literal("gauge"),
  value: z.number(),
  min: z.number(),
  max: z.number(),
  isTime: z.boolean().optional(),
});

export const CustomMetricSummarySchema = z.discriminatedUnion("type", [
  CustomCounterMetricSummarySchema,
  CustomRateMetricSummarySchema,
  CustomTrendMetricSummarySchema,
  CustomGaugeMetricSummarySchema,
]);
export type CustomMetricSummary = z.infer<typeof CustomMetricSummarySchema>;

const CustomMetricsRecordSchema = z
  .unknown()
  .superRefine((val, ctx) => {
    if (
      typeof val === "object" &&
      val !== null &&
      !Array.isArray(val) &&
      Object.hasOwn(val, "__proto__")
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["__proto__"],
        message: "customMetrics cannot contain reserved key '__proto__'",
      });
    }
  })
  .pipe(
    z
      .record(z.string(), CustomMetricSummarySchema)
      .refine(
        (metrics) => Object.keys(metrics).length <= MAX_CUSTOM_METRICS,
        `customMetrics exceeds maximum of ${MAX_CUSTOM_METRICS} entries`,
      ),
  );

export const TopErrorItemSchema = z.object({
  code: z.string(),
  message: z.string(),
  count: z.number().int().nonnegative(),
});
export type TopErrorItem = z.infer<typeof TopErrorItemSchema>;

export const LatencyPercentilesSchema = z.object({
  minMs: z.number().nonnegative(),
  avgMs: z.number().nonnegative(),
  p50Ms: z.number().nonnegative(),
  p90Ms: z.number().nonnegative(),
  p95Ms: z.number().nonnegative(),
  p99Ms: z.number().nonnegative(),
  maxMs: z.number().nonnegative(),
});
export type LatencyPercentiles = z.infer<typeof LatencyPercentilesSchema>;

export const WsTickSnapshotSchema = z.object({
  sessions: z.number().int().nonnegative(),
  msgsSent: z.number().int().nonnegative(),
  msgsReceived: z.number().int().nonnegative(),
});
export type WsTickSnapshot = z.infer<typeof WsTickSnapshotSchema>;

export const WsMetricsSummarySchema = z.object({
  sessions: z.number().int().nonnegative(),
  msgsSent: z.number().int().nonnegative(),
  msgsReceived: z.number().int().nonnegative(),
  connecting: LatencyPercentilesSchema,
  sessionDuration: LatencyPercentilesSchema,
  ping: LatencyPercentilesSchema.optional(),
});
export type WsMetricsSummary = z.infer<typeof WsMetricsSummarySchema>;

export const GrpcStreamsSummarySchema = z.object({
  streams: z.number().int().nonnegative(),
  msgsSent: z.number().int().nonnegative(),
  msgsReceived: z.number().int().nonnegative(),
});
export type GrpcStreamsSummary = z.infer<typeof GrpcStreamsSummarySchema>;

export const RunTickSnapshotSchema = z.object({
  seq: z.number().int().nonnegative(),
  elapsedMs: z.number().int().nonnegative(),
  activeVus: z.number().int().nonnegative(),
  windowReqs: z.number().int().nonnegative(),
  windowErrors: z.number().int().nonnegative(),
  rps: z.number().nonnegative(),
  totalReqs: z.number().int().nonnegative(),
  totalErrors: z.number().int().nonnegative(),
  checksPassed: z.number().int().nonnegative(),
  checksFailed: z.number().int().nonnegative(),
  bytesReceived: z.number().int().nonnegative(),
  bytesSent: z.number().int().nonnegative(),
  latency: LatencyPercentilesSchema,
  rssKb: z.number().int().nonnegative(),
  timestamp: z.string(),
  ws: WsTickSnapshotSchema.optional(),
});
export type RunTickSnapshot = z.infer<typeof RunTickSnapshotSchema>;

export const RunFinalSummarySchema = z.object({
  vus: z.number().int().positive(),
  iterations: z.number().int().nonnegative(),
  httpReqs: z.number().int().nonnegative(),
  httpReqFailed: z.number().int().nonnegative(),
  grpcReqs: z.number().int().nonnegative().optional(),
  grpcReqFailed: z.number().int().nonnegative().optional(),
  grpcLatency: LatencyPercentilesSchema.optional(),
  grpcStreams: GrpcStreamsSummarySchema.optional(),
  transportErrors: z.number().int().nonnegative(),
  checksPassed: z.number().int().nonnegative(),
  checksFailed: z.number().int().nonnegative(),
  bytesReceived: z.number().int().nonnegative(),
  bytesSent: z.number().int().nonnegative(),
  elapsedMs: z.number().int().nonnegative(),
  rps: z.number().nonnegative(),
  latency: LatencyPercentilesSchema,
  thresholdsPassed: z.boolean(),
  thresholdFailures: z.array(z.string()),
  topErrors: z.array(TopErrorItemSchema),
  peakRssKb: z.number().int().nonnegative(),
  kneeDiagnosis: z.string().optional(),
  customMetrics: CustomMetricsRecordSchema.optional(),
  ws: WsMetricsSummarySchema.optional(),
});
export type RunFinalSummary = z.infer<typeof RunFinalSummarySchema>;
