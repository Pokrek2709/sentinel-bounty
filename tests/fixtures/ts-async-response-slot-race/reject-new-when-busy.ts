// Negative fixture (round 320): while a prompt is
// displayed, a new request is rejected immediately and
// the slot is left unchanged — the remediation the
// round-319 draft recommends. The previous occupant is
// never displaced, so approval still resolves the
// displayed request's own promise.

interface BridgeRequest {
  id: string;
}

interface BridgeResponse {
  id: string;
  result: { boc: string };
}

type Slot = {
  resolve: (response: BridgeResponse) => void;
  reject: (error: Error) => void;
} | null;

declare function onTransaction(request: BridgeRequest): Promise<void>;

const responseRef: { current: Slot } = { current: null };

export function handleInjectedRequest(
  request: BridgeRequest,
): Promise<BridgeResponse> {
  return new Promise<BridgeResponse>((resolve, reject) => {
    if (responseRef.current) {
      reject(new Error('Request already in progress'));
      return;
    }
    responseRef.current = { resolve, reject };
    onTransaction(request);
  });
}

export function handleClose(response: BridgeResponse): void {
  responseRef.current?.resolve(response);
  responseRef.current = null;
}
