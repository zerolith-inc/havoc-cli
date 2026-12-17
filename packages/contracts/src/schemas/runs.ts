import { z } from "zod";
import {
  MAX_PROTO_BUNDLE_BYTES,
  MAX_PROTO_FILES,
  MAX_SCRIPT_BYTES,
  MAX_VERIFIED_DURATION_SEC,
  MAX_VERIFIED_VUS,
} from "../limits.js";
import { RunTickSnapshotSchema, RunFinalSummarySchema } from "./telemetry.js";

function isSafeRelativeProtoPath(path: string): boolean {
  if (!path || path.length > 256 || path.includes("\0") || path.includes("\\")) return false;
  if (path.startsWith("/") || path.endsWith("/")) return false;
  const parts = path.split("/");
  return parts.every((seg) => seg.length > 0 && seg !== "." && seg !== "..");
}

export const ProtoFilesSchema = z.record(z.string(), z.string()).superRefine((files, ctx) => {
  const entries = Object.entries(files);
  if (entries.length > MAX_PROTO_FILES) {
    ctx.addIssue({
      code: "custom",
      message: `protoFiles exceeds maximum of ${MAX_PROTO_FILES} files`,
    });
    return;
  }
  let totalBytes = 0;
  const enc = new TextEncoder();
  for (const [key, content] of entries) {
    if (!isSafeRelativeProtoPath(key)) {
      ctx.addIssue({
        code: "custom",
        message: `Invalid protoFiles path '${key}': must be a relative POSIX path without '..'`,
      });
      return;
    }
    totalBytes += enc.encode(content).byteLength;
    if (totalBytes > MAX_PROTO_BUNDLE_BYTES) {
      ctx.addIssue({
        code: "custom",
        message: `protoFiles exceeds maximum total size of ${MAX_PROTO_BUNDLE_BYTES} bytes`,
      });
      return;
    }
  }
});

const ScriptStageSchema = z.object({
  durationNs: z.number().int().nonnegative(),
  target: z.number().int().nonnegative(),
});

export const StageSchedulePlanSchema = z.object({
  initialVus: z.number().int().nonnegative(),
  maxVus: z.number().int().positive(),
  stages: z
    .array(ScriptStageSchema)
    .refine((stages) => stages.some((stage) => stage.durationNs > 0)),
});

export const RunStopReasonSchema = z.enum([
  "completed",
  "threshold_failed",
  "user_stopped",
  "circuit_breaker_error_rate",
  "unverified_domain_guard",
  "ssrf_guard",
  "script_exception",
  "runner_disconnected",
  "dispatch_timeout",
]);
export type RunStopReason = z.infer<typeof RunStopReasonSchema>;

export const RunStatusSchema = z.enum(["queued", "running", "completed", "failed", "stopped"]);
export type RunStatus = z.infer<typeof RunStatusSchema>;

export const CreateRunRequestSchema = z.object({
  script: z.string().min(1).max(MAX_SCRIPT_BYTES),
  scriptName: z.string().trim().min(1).max(128).default("script.ts"),
  vus: z.number().int().min(1).max(MAX_VERIFIED_VUS).optional(),
  durationSec: z.number().int().min(1).max(MAX_VERIFIED_DURATION_SEC).optional(),
  maxDurationSec: z.number().int().min(1).max(MAX_VERIFIED_DURATION_SEC).optional(),
  iterations: z.number().int().min(1).max(100_000_000).optional(),
  region: z.string().trim().min(1).max(32).optional(),
  env: z.record(z.string(), z.string()).default({}),
  insecureSkipTlsVerify: z.boolean().default(false),
  protoFiles: ProtoFilesSchema.optional(),
});
export type CreateRunRequest = z.infer<typeof CreateRunRequestSchema>;

export const TestRunRecordSchema = z.object({
  id: z.string(),
  orgId: z.string(),
  createdByUserId: z.string(),
  scriptName: z.string(),
  status: RunStatusSchema,
  stopReason: RunStopReasonSchema.nullable(),
  errorMessage: z.string().nullable(),
  vus: z.number().int().positive(),
  maxDurationSec: z.number().int().positive(),
  iterations: z.number().int().positive().nullable(),
  region: z.string(),
  targetHostnames: z.array(z.string()),
  heldMicroUsd: z.number().int().nonnegative(),
  chargedMicroUsd: z.number().int().nonnegative().nullable(),
  billedDurationSec: z.number().int().nonnegative().nullable(),
  billedVuSeconds: z.number().int().nonnegative().nullable(),
  summary: RunFinalSummarySchema.nullable(),
  createdAt: z.string(),
  startedAt: z.string().nullable(),
  finishedAt: z.string().nullable(),
  streamWsUrl: z.string(),
});
export type TestRunRecord = z.infer<typeof TestRunRecordSchema>;

export const ListRunsResponseSchema = z.object({
  runs: z.array(TestRunRecordSchema),
});
export type ListRunsResponse = z.infer<typeof ListRunsResponseSchema>;

export const GetRunDetailResponseSchema = z.object({
  run: TestRunRecordSchema,
  ticks: z.array(RunTickSnapshotSchema),
});
export type GetRunDetailResponse = z.infer<typeof GetRunDetailResponseSchema>;

export const RunStreamEventSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("snapshot"),
    run: TestRunRecordSchema,
    ticks: z.array(RunTickSnapshotSchema),
  }),
  z.object({
    type: z.literal("tick"),
    runId: z.string(),
    tick: RunTickSnapshotSchema,
  }),
  z.object({
    type: z.literal("finished"),
    run: TestRunRecordSchema,
  }),
]);
export type RunStreamEvent = z.infer<typeof RunStreamEventSchema>;
