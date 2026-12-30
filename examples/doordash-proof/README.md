# Proof on a real program: DoorDash (HackerOne)

DoorDash's HackerOne policy asks hunters to add `X-Bug-Bounty: <your-hackerone-handle>` to every test request. Anyone can type that header. This folder shows the same requests with huntsig on top.

What was run (Dec 30, 2026):

1. DoorDash's published scope was loaded into huntleash: `www.doordash.com` in scope, its 16 out-of-scope entries out, the required `X-Bug-Bounty` header, 1 request per second.
2. huntleash checked four URLs. It allowed `https://www.doordash.com/robots.txt` and `https://www.doordash.com/`, and blocked `ir.doordash.com` and `track.doordash.com`, which DoorDash lists as out of scope. Blocked URLs never get a request or a signature.
3. huntsig signed the two allowed requests: [request0.txt](request0.txt), [request1.txt](request1.txt). The signature covers the method, host, path, query, the researcher's identity and the program rule that allowed it.
4. Program side, `huntsig check request0.txt --directory directory.json` says **genuine researcher: hackerone/zwanski, allowed under program=doordash**. The same request with the path changed says **bad signature**, and the plain `X-Bug-Bounty` header alone says **unsigned**.

Not done here: sending the requests to DoorDash. The machine this ran on can't reach doordash.com. From your own computer, after `huntsig init`:

```bash
huntsig curl --program doordash -H "X-Bug-Bounty: zwanski" https://www.doordash.com/robots.txt
```

Along the way the test found a bug in huntleash: scope entries written without `https://`, like DoorDash's `doordash.com/orders/drive/*`, lost their path and became a rule for the whole host. Fixed in huntleash (path rules now kept with or without a scheme).

`directory.json` holds only the public key of a throwaway key made for this run.
