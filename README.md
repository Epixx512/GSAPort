# GSAPort

A MobileSubstrate tweak that uses an NSURLProtocol subclass to intercept Apple ID related login requests to run them through Apple's GrandSlam Authentication protocol. Works on iOS 6 through iOS 8, this covers NSURLSession as well. This allows old iOS versions to get past Apple ID authentication, as they don't natively have GSA.
GSAPort also spoofs API, app, and OS version for Find My Friends and Find My iPhone.
Fixes capitalization for APS Environment for FMIP and FMF to fix FMIP registration and FMF location sharing. The FMF part also makes the annoying "Sign In Required" prompt go away.
Patches the dsxmlrpc request from AppleIDAuthAgent, replacing the productName with iOS, from iPhone OS. Otherwise the server complains about an unsupported system version. I'm not entirely sure what this request is used for, but it does seem to contain some important certificate related data.

AI usage: GSAPort is partially AI assisted, with Claude Sonnet 5.5. AI assisted means parts of its code are corrected by AI, while most of the code is still human written. I do have Obj-C experience, and I have throughly checked all AI-touched portions of GSAPort. Most of the SRP algorithm comes from https://github.com/cocagne/pysrp, and AI was used to convert the more complicated components to the C equivalent. This does *NOT* mean the project is vibecoded!!

References:
https://gist.github.com/JJTech0130/049716196f5f1751b8944d93e73d3452
https://github.com/ionescu007/Blackwood-4NT/blob/main/README.md
https://github.com/mwpcheung/gsalogin
https://theapplewiki.com/wiki/Grand%5FSlam%5FAuthentication
https://github.com/MathewYaldo/Apple-GSA-Protocol
and my own macOS Sierra and iOS 10 auth transactions

Anisette server is https://mac-ani.jkcoxson.com/. Your hardware UUID is sent to my server, which then uses that upstream anisette server to provision a new machine identity. My server then stores that blob with your UUID, so when your device asks my server for anisette headers, it will request headers using that blob, so the output will always be the same machine identity to avoid conflicts. Using the headers on the root page of mac-ani.jkcoxson.com can get your account locked, so don't do that.

TO BE CLEAR, YOUR CREDENTIALS ARE NOT SENT TO MY, OR ANYONE OTHER THAN APPLE'S SERVER(S) UNDER ANY CIRCUMSTANCE! MY ANISETTE SERVER IS PURELY FOR MACHINE PROVISIONING DATA! YOUR CREDENTIALS ARE ONLY SENT TO APPLE DIRECTLY THROUGH SRP, NOT AS PLAINTEXT.

Also, special thanks to GSAPort Beta by sdhEmily: https://github.com/sdhEmily/GSAPort. It is what originally implemented SMS and the UI alerts, and I took some inspiration from that.