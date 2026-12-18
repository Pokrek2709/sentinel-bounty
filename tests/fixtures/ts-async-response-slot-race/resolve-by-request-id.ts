// Negative fixture (round 320): the slot stores the
// request id and the approval path resolves only when the
// slot id matches the displayed request id. The rest of
// the shape (previous rejection, overwrite, unawaited
// dispatch) is deliberately present: the id check alone
// must silence the detector.

interface BridgeRequest {
  id: string;
}

interface BridgeResponse {
  id: string;
  result: { boc: string };
}

type Slot = {
  id: string;
  resolve: (response: BridgeResponse) => void;
  reject: (error: Error) => void;
} | null;

declare function onTransaction(request: BridgeRequest): Promise<void>;

const responseRef: { current: Slot } = { current: null };
let displayedRequest: BridgeRequest | null = null;

export function handleInjectedRequest(
  request: BridgeRequest,
): Promise<BridgeResponse> {
  return new Promise<BridgeResponse>((resolve, reject) => {
    responseRef.current?.reject(new Error('Request Cancelled'));
    responseRef.current = { id: request.id, resolve, reject };
    onTransaction(request);
  });
}

export function handleClose(boc: string): void {
  const request = displayedRequest;
  if (request === null || responseRef.current === null) {
    return;
  }
  if (responseRef.current.id !== request.id) {
    return;
  }
  const response: BridgeResponse = { id: request.id, result: { boc } };
  responseRef.current?.resolve(response);
  responseRef.current = null;
  displayedRequest = null;
}
