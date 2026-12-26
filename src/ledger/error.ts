/** Why the ledger could not record. The code is for programs, the message for people. */
export type LedgerErrorCode = 'platform' | 'key' | 'damaged' | 'busy' | 'write';

export class LedgerError extends Error {
  readonly code: LedgerErrorCode;
  constructor(code: LedgerErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'LedgerError';
    this.code = code;
  }
}
