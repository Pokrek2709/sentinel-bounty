// SYNTHETIC corpus fixture (round 320): minimal extraction of
// the Keeper TON Connect response-routing pattern pinned in
// round 319 (TonConnectSubscription.tsx:38-56,91-102,150-161),
// NOT a copy of the upstream file. A second injected request
// rejects the first promise and overwrites the single response
// slot before onTransaction runs; onTransaction throws
// "already in progress" unawaited, so the first prompt stays
// displayed; approval resolves whatever promise is in the slot
// now with a response carrying the displayed request's id.

interface BridgeRequest {
  id: string;
  payload: string;
}

interface BridgeResponse {
  id: string;
  result: { boc: string };
}

type Slot = {
  resolve: (response: BridgeResponse) => void;
  reject: (error: Error) => void;
} | null;

const injectedBridgeResponseRef: { current: Slot } = { current: null };
let displayedRequest: BridgeRequest | null = null;

async function onTransaction(request: BridgeRequest): Promise<void> {
  if (displayedRequest !== null) {
    throw new Error('Request already in progress');
  }
  displayedRequest = request;
}

export function useInjectedBridgeRequestsSubscription(
  subscribe: (handler: (request: BridgeRequest) => Promise<BridgeResponse>) => void,
): void {
  subscribe(
    (request: BridgeRequest) =>
      new Promise<BridgeResponse>((resolve, reject) => {
        injectedBridgeResponseRef.current?.reject(new Error('Request Cancelled'));
        injectedBridgeResponseRef.current = { resolve, reject };
        onTransaction(request);
      }),
  );
}

export function handleClose(boc: string): void {
  const request = displayedRequest;
  if (request === null) {
    return;
  }
  const response: BridgeResponse = { id: request.id, result: { boc } };
  injectedBridgeResponseRef.current?.resolve(response);
  injectedBridgeResponseRef.current = null;
  displayedRequest = null;
}
