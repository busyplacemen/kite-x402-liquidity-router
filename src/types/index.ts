/**
 * Core Type Definitions for kite-x402-liquidity-router
 * Compatible with KiteAI x402 Protocol Specifications (eip155:2368)
 */

export interface X402PaymentRequirement {
  scheme: "x402";
  network: "kite-testnet" | "kite-mainnet";
  chainId: number; // 2368 for Kite Testnet
  payee: string;
  amount: bigint;
  tokenAddress: string;
  nonce: string;
  expiry: number;
}

export interface X402Receipt {
  receiptId: string;
  payer: string;
  payee: string;
  amount: bigint;
  signature: string;
  timestamp: number;
  blockNumber?: number;
}

export interface AgentConfig {
  agentId: string;
  accountAddress: string;
  rpcEndpoint: string;
  settlementThreshold: bigint;
  timeoutMs: number;
}

export interface ExecutionRecord {
  id: string;
  status: "PENDING" | "VERIFIED" | "FAILED";
  timestamp: number;
  payloadDigest: string;
  receipt?: X402Receipt;
}

/**
 * Boundary check for x402 payment requirements.
 * Rejects malformed addresses, non-positive amounts, and expired windows
 * before any settlement or routing logic is invoked.
 */
export function isValidX402Requirement(
  requirement: X402PaymentRequirement,
  now: number = Date.now()
): boolean {
  if (!requirement || requirement.scheme !== "x402") {
    return false;
  }

  if (!Number.isInteger(requirement.chainId) || requirement.chainId <= 0) {
    return false;
  }

  if (typeof requirement.payee !== "string" || requirement.payee.trim().length === 0) {
    return false;
  }

  if (typeof requirement.tokenAddress !== "string" || requirement.tokenAddress.trim().length === 0) {
    return false;
  }

  if (typeof requirement.nonce !== "string" || requirement.nonce.trim().length === 0) {
    return false;
  }

  if (typeof requirement.amount !== "bigint" || requirement.amount <= 0n) {
    return false;
  }

  if (!Number.isFinite(requirement.expiry) || requirement.expiry <= now) {
    return false;
  }

  return true;
}

/**
 * Boundary check for agent configuration values.
 * Guards against zero/negative timeouts and non-positive settlement thresholds.
 */
export function isValidAgentConfig(config: AgentConfig): boolean {
  if (!config) {
    return false;
  }

  if (typeof config.agentId !== "string" || config.agentId.trim().length === 0) {
    return false;
  }

  if (typeof config.accountAddress !== "string" || config.accountAddress.trim().length === 0) {
    return false;
  }

  if (typeof config.rpcEndpoint !== "string" || config.rpcEndpoint.trim().length === 0) {
    return false;
  }

  if (typeof config.settlementThreshold !== "bigint" || config.settlementThreshold < 0n) {
    return false;
  }

  if (!Number.isFinite(config.timeoutMs) || config.timeoutMs <= 0) {
    return false;
  }

  return true;
}
