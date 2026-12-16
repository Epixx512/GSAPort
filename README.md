# GSAPort

A MobileSubstrate tweak that uses an NSURLProtocol subclass to intercept Apple ID related login requests to run them through Apple's GrandSlam Authentication protocol. Works on iOS 6 through iOS 8, this covers NSURLSession as well. This allows old iOS versions to get past Apple ID authentication, as they don't natively have GSA.
GSAPort also spoofs API, app, and OS version for Find My Friends and Find My iPhone.
Fixes capitalization for APS Environment for FMIP and FMF to fix FMIP registration and FMF location sharing. The FMF part also makes the annoying "Sign In Required" prompt go away.
Patches the dsxmlrpc request from AppleIDAuthAgent, replacing the productName with iOS, from iPhone OS. Otherwise the server complains about an unsupported system version. I'm not entirely sure what this request is used for, but it does seem to contain some important certificate related data.

AI usage: GSAPort is partially AI assisted, with Claude Sonnet 5.5. AI assisted means parts of its code are corrected by AI, while most of the code is still human written. I do have Obj-C experience, and I have throughly checked all AI-touched portions of GSAPort. Most of the SRP algorithm comes from https://github.com/cocagne/pysrp, and AI was used to convert the more complicated components to the C equivalent. This does *NOT* mean the project is vibecoded!!

Big source of information: https://gist.github.com/JJTech0130/049716196f5f1751b8944d93e73d3452. Anisette server is https://mac-ani.jkcoxson.com/, with machine provisioning. Using the headers on the root page can get your account locked, so don't do that.
