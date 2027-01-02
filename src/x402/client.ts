import crypto from "crypto";
import { X402PaymentRequirement, X402Receipt } from "../types";

/**
 * Client-side helper for the x402 "Payment Required" (HTTP 402) flow.
 *
 * It parses `WWW-Authenticate` challenges returned by a payee, produces a
 * signed receipt that satisfies the challenge, and provides a payee-side
 * verification helper for incoming receipts.
 *
 * @example
 * ```ts
 * const handler = new X402PaymentHandler(privateKey, accountAddress);
 * const req = handler.parseChallenge(wwwAuthenticateHeader);
 * const receipt = handler.generateReceipt(req);
 * ```
 */
export class X402PaymentHandler {
  private readonly privateKey: string;
  public readonly accountAddress: string;

  /**
   * @param privateKey Secret used as the HMAC key when signing receipts. Keep it out of logs.
   * @param accountAddress Payer address recorded on generated receipts and included in the signature payload.
   */
  constructor(privateKey: string, accountAddress: string) {
    this.privateKey = privateKey;
    this.accountAddress = accountAddress;
  }

  /**
   * Parse a `WWW-Authenticate` header from an HTTP 402 Payment Required response
   * into a structured {@link X402PaymentRequirement}.
   *
   * The header is expected as a comma-separated list of `key=value` pairs, for
   * example `x402 payee=0xabc, amount=1000, token=0xdef, nonce=n1, expiry=1700000000000`.
   * Surrounding quotes on values are stripped. Defaults of `scheme: "x402"`,
   * `chainId: 2368`, and `network: "kite-testnet"` are applied when not overridden.
   *
   * @param headerValue Raw `WWW-Authenticate` header value.
   * @returns The parsed payment requirement.
   * @throws {Error} If the header is empty, `amount` is not a non-negative integer,
   *   `expiry` is not a finite number, or any of `payee`, `amount`, `nonce`, or
   *   `expiry` is missing.
   */
  public parseChallenge(headerValue: string): X402PaymentRequirement {
    if (typeof headerValue !== "string" || headerValue.trim().length === 0) {
      throw new Error("Invalid x402 challenge: empty WWW-Authenticate header");
    }

    const parts = headerValue.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
    const result: Partial<X402PaymentRequirement> = {
      scheme: "x402",
      chainId: 2368,
      network: "kite-testnet",
    };

    for (const part of parts) {
      const [key, rawVal] = part.split("=").map((v) => v.trim().replace(/^"|"$/g, ""));
      if (!key || rawVal === undefined) continue;
      if (key === "payee") result.payee = rawVal;
      if (key === "amount") {
        if (!/^\d+$/.test(rawVal)) {
          throw new Error(`Invalid x402 challenge: malformed amount "${rawVal}"`);
        }
        result.amount = BigInt(rawVal);
      }
      if (key === "token") result.tokenAddress = rawVal;
      if (key === "nonce") result.nonce = rawVal;
      if (key === "expiry") {
        // Reject trailing garbage (e.g. "1700000000000abc") that parseInt would silently truncate.
        const expiry = /^-?\d+$/.test(rawVal) ? parseInt(rawVal, 10) : NaN;
        if (!Number.isFinite(expiry)) {
          throw new Error(`Invalid x402 challenge: malformed expiry "${rawVal}"`);
        }
        result.expiry = expiry;
      }
    }

    if (!result.payee || result.amount === undefined || !result.nonce || result.expiry === undefined) {
      throw new Error("Invalid x402 challenge: missing required fields (payee, amount, nonce, expiry)");
    }

    return result as X402PaymentRequirement;
  }

  /**
   * Generate a signed cryptographic receipt that satisfies the given x402 challenge.
   *
   * A random receipt id and current timestamp are combined with the payer address,
   * payee, amount, and challenge nonce into a digest payload, which is signed with
   * HMAC-SHA256 using the configured private key.
   *
   * @param req Parsed payment requirement to satisfy.
   * @returns A receipt containing the payer, payee, amount, signature, and timestamp.
   */
  public generateReceipt(req: X402PaymentRequirement): X402Receipt {
    const receiptId = `rcpt_${crypto.randomBytes(12).toString("hex")}`;
    const timestamp = Date.now();
    const digestPayload = `${receiptId}:${this.accountAddress}:${req.payee}:${req.amount}:${req.nonce}:${timestamp}`;
    const signature = crypto.createHmac("sha256", this.privateKey).update(digestPayload).digest("hex");

    return {
      receiptId,
      payer: this.accountAddress,
      payee: req.payee,
      amount: req.amount,
      signature,
      timestamp,
    };
  }

  /**
   * Verify a receipt against the original challenge on the payee side.
   *
   * Checks that the receipt and challenge are present, that payee addresses match
   * (case-insensitive), that the receipt amount covers the required amount, that the
   * challenge has not expired, and that a non-empty signature is attached.
   *
   * Note: this helper does not recompute the HMAC signature; it only checks presence
   * and shape. Callers that need cryptographic verification must validate the
   * signature against the expected digest payload separately.
   *
   * @param receipt Receipt produced by {@link generateReceipt}.
   * @param req Challenge the receipt is being verified against.
   * @returns `true` if the receipt satisfies the structural and expiry checks, otherwise `false`.
   */
  public verifyReceipt(receipt: X402Receipt, req: X402PaymentRequirement): boolean {
    if (!receipt || !req) return false;
    if (!receipt.payee || !req.payee) return false;
    if (receipt.payee.toLowerCase() !== req.payee.toLowerCase()) return false;
    if (receipt.amount === undefined || req.amount === undefined) return false;
    if (receipt.amount < req.amount) return false;
    if (!Number.isFinite(req.expiry)) return false;
    if (Date.now() > req.expiry) return false;
    return Boolean(receipt.signature && receipt.signature.length > 0);
  }
}
