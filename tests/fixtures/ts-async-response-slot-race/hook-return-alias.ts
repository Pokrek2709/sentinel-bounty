// SYNTHETIC fixture (round 345): the alias shape that made
// the detector miss the real Keeper source in round 338.
// The hook writes the slot as `ref.current` and returns the
// ref; the caller renames it to `injectedBridgeResponseRef`
// and the approval path resolves
// `injectedBridgeResponseRef.current`. Same single slot,
// two names, split across the hook return boundary. Not a
// copy of the upstream file.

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

declare function useRef<T>(initial: T): { current: T };

let displayedRequest: BridgeRequest | null = null;

export function useInjectedBridgeRequestsSubscription(
  subscribe: (handler: (request: BridgeRequest) => Promise<BridgeResponse>) => void,
  setRequest: (request: BridgeRequest) => void,
): { current: Slot } {
  const ref = useRef<Slot>(null);
  subscribe(
    (request: BridgeRequest) =>
      new Promise<BridgeResponse>((resolve, reject) => {
        ref.current?.reject(new Error('Request Cancelled'));
        ref.current = { resolve, reject };
        setRequest(request);
      }),
  );
  return ref;
}

export function TonConnectSubscription(): void {
  const injectedBridgeResponseRef = useInjectedBridgeRequestsSubscription(
    () => undefined,
    (request) => {
      if (displayedRequest !== null) {
        throw new Error('Request already in progress');
      }
      displayedRequest = request;
    },
  );

  const handleClose = (boc: string): void => {
    const request = displayedRequest;
    if (request === null) {
      return;
    }
    const response: BridgeResponse = { id: request.id, result: { boc } };
    injectedBridgeResponseRef.current?.resolve(response);
    injectedBridgeResponseRef.current = null;
    displayedRequest = null;
  };

  void handleClose;
}
