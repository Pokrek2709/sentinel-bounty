// Negative fixture (round 320): ordinary single-request
// promise bridging. The slot is assigned, dispatch is
// awaited, and approval resolves the current occupant —
// but no previous occupant is ever rejected or displaced,
// so there is no second requester to misroute to.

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

export async function handleInjectedRequest(
  request: BridgeRequest,
): Promise<BridgeResponse> {
  const response = new Promise<BridgeResponse>((resolve, reject) => {
    responseRef.current = { resolve, reject };
  });
  await onTransaction(request);
  return response;
}

export function handleClose(response: BridgeResponse): void {
  responseRef.current?.resolve(response);
  responseRef.current = null;
}
