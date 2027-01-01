// ============================================================
// API MUTATION GENERATION TRACKER
// ============================================================
//
// Tracks state-changing request boundaries.
//
// Responsibilities:
// - Track active mutations.
// - Advance the generation when mutations start or settle.
// - Capture the mutation state when a read begins.
// - Prevent retries from crossing mutation boundaries.
// - Support concurrent mutations.
// - Prevent duplicate mutation settlement.
//
// This module does not execute HTTP requests.
// It does not manage the in-flight GET request registry.
// ============================================================

// ============================================================
// MUTATION TRACKER FACTORY
// ============================================================

export function createMutationTracker() {
  let generation = 0;

  const activeMutations = new Set();

  // Associate snapshots with this tracker instance.

  const issuedSnapshots = new WeakSet();

  // ==========================================================
  // START MUTATION
  // ==========================================================

  function beginMutation() {
    const token = Symbol("api-mutation");

    activeMutations.add(token);

    generation += 1;

    return token;
  }

  // ==========================================================
  // SETTLE MUTATION
  // ==========================================================

  function endMutation(token) {
    // Unknown or previously settled tokens must not modify
    // the mutation count or generation.

    if (!activeMutations.delete(token)) {
      return false;
    }

    generation += 1;

    return true;
  }

  // ==========================================================
  // CAPTURE READ STATE
  // ==========================================================

  function captureRead() {
    const snapshot = Object.freeze({
      generation,
      startedDuringMutation:
        activeMutations.size > 0,
    });

    issuedSnapshots.add(snapshot);

    return snapshot;
  }

  // ==========================================================
  // RETRY SAFETY CHECK
  // ==========================================================

  function canRetry(snapshot) {
    if (
      !snapshot ||
      typeof snapshot !== "object" ||
      !issuedSnapshots.has(snapshot)
    ) {
      return false;
    }

    // Reads started during mutations cannot be retried.

    if (snapshot.startedDuringMutation) {
      return false;
    }

    // Do not retry while any mutation remains active.

    if (activeMutations.size > 0) {
      return false;
    }

    // A changed generation means that at least one mutation
    // boundary has occurred since the initial read.

    return snapshot.generation === generation;
  }

  // ==========================================================
  // CURRENT STATE
  // ==========================================================

  function getGeneration() {
    return generation;
  }

  function getActiveMutationCount() {
    return activeMutations.size;
  }

  function hasActiveMutations() {
    return activeMutations.size > 0;
  }

  // ==========================================================
  // PUBLIC TRACKER INTERFACE
  // ==========================================================

  return Object.freeze({
    beginMutation,
    endMutation,
    captureRead,
    canRetry,
    getGeneration,
    getActiveMutationCount,
    hasActiveMutations,
  });
}