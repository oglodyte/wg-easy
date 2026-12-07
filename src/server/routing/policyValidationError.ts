export class PolicyValidationError extends Error {
  constructor(
    readonly code: string,
    readonly detail: {
      groupIds?: number[];
      clientIds?: number[];
      interfaceId?: string;
      destination?: string;
      budget?: string;
      limit?: number;
      actual?: number;
    } = {}
  ) {
    // Deliberately exclude input strings/keys from errors and logs.
    super(`Routing policy: ${code}`);
    this.name = 'PolicyValidationError';
  }
}
