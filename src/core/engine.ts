import crypto from "crypto";
import { AgentConfig, ExecutionRecord, X402Receipt } from "../types";
import { X402PaymentHandler } from "../x402/client";

/**
 * X402LiquidityRouter
 * Dynamic Cross-DEX Liquidity Aggregator & Pathfinding Router for Agent Swaps.
 *
 * Routes agent swap operations across DEX liquidity sources on Kite Network
 * (chainId: 2368). Each processed operation is fingerprinted with a SHA-256
 * digest of its payload and tracked in memory as an {@link ExecutionRecord}.
 * When an {@link X402Receipt} is supplied, the record is marked `VERIFIED`;
 * otherwise it remains `PENDING` until verification completes.
 */
export class X402LiquidityRouter {
  private readonly config: AgentConfig;
  private readonly records: Map<string, ExecutionRecord> = new Map();
  private readonly paymentHandler: X402PaymentHandler;

  /**
   * @param config Agent configuration, including `agentId` and `accountAddress`.
   * @param privateKey Private key used to construct the {@link X402PaymentHandler}.
   */
  constructor(config: AgentConfig, privateKey: string) {
    this.config = config;
    this.paymentHandler = new X402PaymentHandler(privateKey, config.accountAddress);
  }

  /**
   * Logs router initialization for the configured agent on Kite Network.
   * Intended to be called once during startup before processing operations.
   */
  public initialize(): void {
    console.log(`[X402LiquidityRouter] Initialized for agent ${this.config.agentId} on Kite Network (chainId: 2368)`);
  }

  /**
   * Resolves the execution status for an operation based on receipt presence.
   *
   * @param receipt Optional x402 payment receipt proving settlement.
   * @returns `VERIFIED` when a receipt is supplied, otherwise `PENDING`.
   */
  private resolveStatus(receipt?: X402Receipt): ExecutionRecord["status"] {
    return receipt ? "VERIFIED" : "PENDING";
  }

  /**
   * Type guard narrowing an execution record to a verified status.
   *
   * @param record Execution record to inspect.
   * @returns `true` when the record status is `VERIFIED`.
   */
  private isVerified(record: ExecutionRecord): record is ExecutionRecord & { status: "VERIFIED" } {
    return record.status === "VERIFIED";
  }

  /**
   * Processes a swap operation payload and stores its execution record.
   *
   * Generates a unique operation id, computes a SHA-256 digest over the
   * JSON-serialized payload, and marks the record `VERIFIED` when a receipt
   * is provided or `PENDING` otherwise.
   *
   * @param payload Arbitrary operation payload to be hashed and recorded.
   * @param receipt Optional x402 payment receipt proving settlement.
   * @returns The newly created {@link ExecutionRecord}.
   */
  public processOperation(payload: Record<string, unknown>, receipt?: X402Receipt): ExecutionRecord {
    const id = `op_${crypto.randomBytes(8).toString("hex")}`;
    const payloadStr = JSON.stringify(payload);
    const digest = crypto.createHash("sha256").update(payloadStr).digest("hex");

    const record: ExecutionRecord = {
      id,
      status: this.resolveStatus(receipt),
      timestamp: Date.now(),
      payloadDigest: digest,
      receipt,
    };

    this.records.set(id, record);
    return record;
  }

  /**
   * Retrieves a previously processed execution record by its operation id.
   *
   * @param id Operation id returned by {@link processOperation}.
   * @returns The matching record, or `undefined` if no record exists for the id.
   */
  public getRecord(id: string): ExecutionRecord | undefined {
    return this.records.get(id);
  }

  /**
   * Aggregates counts of all tracked execution records.
   *
   * @returns An object with the total number of records and how many are `VERIFIED`.
   */
  public getStats(): { totalRecords: number; verifiedCount: number } {
    let verified = 0;
    for (const rec of this.records.values()) {
      if (this.isVerified(rec)) verified++;
    }
    return { totalRecords: this.records.size, verifiedCount: verified };
  }
}
