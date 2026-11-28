/**
 * Centralized Single Source of Truth for Security Domain Constants.
 * Defines scoring weights, TLS posture penalties, and grading thresholds.
 */

export const SEVERITY_PENALTIES = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 5,
  LOW: 1,
  INFO: 0,
} as const;

export const TLS_POSTURE_PENALTIES = {
  Invalid: 20,
  None: 35,
  Expiring: 10,
  Unreachable: 15,
} as const;

export const SCORE_GRADE_THRESHOLDS = {
  A: 90,
  B: 80,
  C: 70,
  D: 60,
} as const;
