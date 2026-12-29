#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>
#import <IOKit/IOKitLib.h>
#import <UIKit/UIKit.h>
#import <zlib.h>
#import <notify.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

// cause ios 5 gzips its requests, gsaport can't read it otherwise
static NSData *gunzipData(NSData *data) {
    if (!data || data.length < 2) return data;
    const uint8_t *bytes = data.bytes;
    if (bytes[0] != 0x1f || bytes[1] != 0x8b) return data;
    z_stream stream;
    memset(&stream, 0, sizeof(stream));
    stream.next_in = (Bytef *)data.bytes;
    stream.avail_in = (uInt)data.length;
    if (inflateInit2(&stream, 15 + 32) != Z_OK) return data;
    NSMutableData *output = [NSMutableData dataWithLength:data.length * 4];
    int status = Z_OK;
    while (status == Z_OK) {
        if (stream.total_out >= output.length) {
            [output increaseLengthBy:data.length];
        }
        stream.next_out = (Bytef *)output.mutableBytes + stream.total_out;
        stream.avail_out = (uInt)(output.length - stream.total_out);
        status = inflate(&stream, Z_NO_FLUSH);
    }
    inflateEnd(&stream);
    if (status != Z_STREAM_END) return data;
    [output setLength:stream.total_out];
    return output;
}

// this took me a long time to figure out. apple's gateway server on gsa only allows up to 2 requests per connection. if you exceed that you will get a 503.
static NSData *sendRequestFreshConnection(NSURLRequest *request, NSURLResponse **outResponse, NSError **outError) {
    CFHTTPMessageRef msg = CFHTTPMessageCreateRequest(kCFAllocatorDefault, (__bridge CFStringRef)request.HTTPMethod, (__bridge CFURLRef)request.URL, kCFHTTPVersion1_1);
    for (NSString *key in request.allHTTPHeaderFields) {
        CFHTTPMessageSetHeaderFieldValue(msg, (__bridge CFStringRef)key, (__bridge CFStringRef)[request valueForHTTPHeaderField:key]);
    }
    if (request.HTTPBody) CFHTTPMessageSetBody(msg, (__bridge CFDataRef)request.HTTPBody);
    CFReadStreamRef stream = CFReadStreamCreateForHTTPRequest(kCFAllocatorDefault, msg);
    CFRelease(msg);
    CFReadStreamSetProperty(stream, kCFStreamPropertyHTTPAttemptPersistentConnection, kCFBooleanFalse);
    CFDictionaryRef proxySettings = CFNetworkCopySystemProxySettings();
    if (proxySettings) {
        CFReadStreamSetProperty(stream, kCFStreamPropertyHTTPProxy, proxySettings);
        CFRelease(proxySettings);
    }
    CFReadStreamOpen(stream);
    NSMutableData *data = [NSMutableData data];
    UInt8 buf[4096];
    CFIndex n;
    while ((n = CFReadStreamRead(stream, buf, sizeof(buf))) > 0) [data appendBytes:buf length:n];
    CFTypeRef resp = CFReadStreamCopyProperty(stream, kCFStreamPropertyHTTPResponseHeader);
    CFReadStreamClose(stream);
    if (!resp) { CFRelease(stream); if (outError) *outError = [NSError errorWithDomain:NSURLErrorDomain code:-1 userInfo:nil]; return nil; }
    NSDictionary *fields = (__bridge_transfer NSDictionary *)CFHTTPMessageCopyAllHeaderFields((CFHTTPMessageRef)resp);
    if (outResponse) *outResponse = [[NSHTTPURLResponse alloc] initWithURL:request.URL statusCode:CFHTTPMessageGetResponseStatusCode((CFHTTPMessageRef)resp) HTTPVersion:@"HTTP/1.1" headerFields:fields];
    CFRelease(resp);
    CFRelease(stream);
    return data;
}

static int srp_initialized = 0;

typedef struct { BIGNUM *N; BIGNUM *g; } NGConstant;

static NGConstant *new_ng(void) {
    NGConstant *ng = (NGConstant *)malloc(sizeof(NGConstant));
    ng->N = BN_new();
    ng->g = BN_new();
    BN_hex2bn(&ng->N, "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB694B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73");
    BN_hex2bn(&ng->g, "2");
    return ng;
}

static void delete_ng(NGConstant *ng) {
    if (ng) { BN_free(ng->N); BN_free(ng->g); free(ng); }
}

struct SRPUser {
    NGConstant *ng;
    BIGNUM *a;
    BIGNUM *A;
    BIGNUM *S;
    const unsigned char *bytes_A;
    int authenticated;
    const char *username;
    const unsigned char *password;
    int password_len;
    unsigned char M[CC_SHA256_DIGEST_LENGTH];
    unsigned char H_AMK[CC_SHA256_DIGEST_LENGTH];
    unsigned char session_key[CC_SHA256_DIGEST_LENGTH];
};

static void srp_init_random(void) {
    if (srp_initialized) return;
    FILE *fp = fopen("/dev/urandom", "r");
    if (fp) {
        unsigned char buff[64];
        size_t r = fread(buff, sizeof(buff), 1, fp);
        if (r == 1) { RAND_seed(buff, sizeof(buff)); srp_initialized = 1; }
        fclose(fp);
    }
}

static BIGNUM *H_nn(const BIGNUM *n1, const BIGNUM *n2, int pad_len) {
    unsigned char buff[CC_SHA256_DIGEST_LENGTH];
    unsigned char *bin = (unsigned char *)calloc(pad_len * 2, 1);
    int len_n1 = BN_num_bytes(n1);
    int len_n2 = BN_num_bytes(n2);
    BN_bn2bin(n1, bin + (pad_len - len_n1));
    BN_bn2bin(n2, bin + pad_len + (pad_len - len_n2));
    CC_SHA256(bin, pad_len * 2, buff);
    free(bin);
    return BN_bin2bn(buff, CC_SHA256_DIGEST_LENGTH, NULL);
}

static BIGNUM *H_ns(const BIGNUM *n, const unsigned char *bytes, int len_bytes) {
    unsigned char buff[CC_SHA256_DIGEST_LENGTH];
    int len_n = BN_num_bytes(n);
    unsigned char *bin = (unsigned char *)malloc(len_n + len_bytes);
    BN_bn2bin(n, bin);
    memcpy(bin + len_n, bytes, len_bytes);
    CC_SHA256(bin, len_n + len_bytes, buff);
    free(bin);
    return BN_bin2bn(buff, CC_SHA256_DIGEST_LENGTH, NULL);
}

static BIGNUM *calculate_x(const BIGNUM *salt, const unsigned char *password, int password_len) {
    unsigned char ucp_hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    unsigned char colon = ':';
    CC_SHA256_Update(&ctx, &colon, 1);
    CC_SHA256_Update(&ctx, password, password_len);
    CC_SHA256_Final(ucp_hash, &ctx);
    return H_ns(salt, ucp_hash, CC_SHA256_DIGEST_LENGTH);
}

static void hash_num(const BIGNUM *n, unsigned char *dest) {
    int nbytes = BN_num_bytes(n);
    unsigned char *bin = (unsigned char *)malloc(nbytes);
    BN_bn2bin(n, bin);
    CC_SHA256(bin, nbytes, dest);
    free(bin);
}

static void update_hash_n(CC_SHA256_CTX *ctx, const BIGNUM *n) {
    int len = BN_num_bytes(n);
    unsigned char *bin = (unsigned char *)malloc(len);
    BN_bn2bin(n, bin);
    CC_SHA256_Update(ctx, bin, len);
    free(bin);
}

static void hash_num_padded(const BIGNUM *n, int pad_len, unsigned char *dest) {
    unsigned char *bin = (unsigned char *)calloc(pad_len, 1);
    int len = BN_num_bytes(n);
    BN_bn2bin(n, bin + (pad_len - len));
    CC_SHA256(bin, pad_len, dest);
    free(bin);
}

static void update_hash_n_padded(CC_SHA256_CTX *ctx, const BIGNUM *n, int pad_len) {
    unsigned char *bin = (unsigned char *)calloc(pad_len, 1);
    int len = BN_num_bytes(n);
    BN_bn2bin(n, bin + (pad_len - len));
    CC_SHA256_Update(ctx, bin, pad_len);
    free(bin);
}

static void calculate_M(NGConstant *ng, unsigned char *dest, const char *I, const BIGNUM *s, const BIGNUM *A, const BIGNUM *B, const unsigned char *K, int pad_len) {
    unsigned char H_N[CC_SHA256_DIGEST_LENGTH];
    unsigned char H_g[CC_SHA256_DIGEST_LENGTH];
    unsigned char H_I[CC_SHA256_DIGEST_LENGTH];
    unsigned char H_xor[CC_SHA256_DIGEST_LENGTH];
    hash_num_padded(ng->N, pad_len, H_N);
    hash_num_padded(ng->g, pad_len, H_g);
    CC_SHA256((const unsigned char *)I, strlen(I), H_I);
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) H_xor[i] = H_N[i] ^ H_g[i];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, H_xor, CC_SHA256_DIGEST_LENGTH);
    CC_SHA256_Update(&ctx, H_I, CC_SHA256_DIGEST_LENGTH);
    update_hash_n(&ctx, s);
    update_hash_n(&ctx, A);
    update_hash_n(&ctx, B);
    CC_SHA256_Update(&ctx, K, CC_SHA256_DIGEST_LENGTH);
    CC_SHA256_Final(dest, &ctx);
}

static void calculate_H_AMK(unsigned char *dest, const BIGNUM *A, const unsigned char *M, const unsigned char *K, int pad_len) {
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    update_hash_n_padded(&ctx, A, pad_len);
    CC_SHA256_Update(&ctx, M, CC_SHA256_DIGEST_LENGTH);
    CC_SHA256_Update(&ctx, K, CC_SHA256_DIGEST_LENGTH);
    CC_SHA256_Final(dest, &ctx);
}

static struct SRPUser *srp_user_new(const char *username, const unsigned char *bytes_password, int len_password) {
    struct SRPUser *usr = (struct SRPUser *)malloc(sizeof(struct SRPUser));
    srp_init_random();
    usr->ng = new_ng();
    usr->a = BN_new();
    usr->A = BN_new();
    usr->S = BN_new();
    usr->username = strdup(username);
    usr->password = (const unsigned char *)malloc(len_password);
    memcpy((void *)usr->password, bytes_password, len_password);
    usr->password_len = len_password;
    usr->authenticated = 0;
    usr->bytes_A = NULL;
    return usr;
}

static void srp_user_set_password(struct SRPUser *usr, const unsigned char *bytes_password, int len_password) {
    if (usr->password) {
        memset((void *)usr->password, 0, usr->password_len);
        free((void *)usr->password);
    }
    usr->password = (const unsigned char *)malloc(len_password);
    memcpy((void *)usr->password, bytes_password, len_password);
    usr->password_len = len_password;
}

static void srp_user_start_authentication(struct SRPUser *usr, const unsigned char **bytes_A, int *len_A) {
    BN_CTX *ctx = BN_CTX_new();
    BN_rand(usr->a, 256, -1, 0);
    BN_mod_exp(usr->A, usr->ng->g, usr->a, usr->ng->N, ctx);
    BN_CTX_free(ctx);
    *len_A = BN_num_bytes(usr->A);
    *bytes_A = (const unsigned char *)malloc(*len_A);
    BN_bn2bin(usr->A, (unsigned char *)*bytes_A);
    usr->bytes_A = *bytes_A;
}

static void srp_user_process_challenge(struct SRPUser *usr, const unsigned char *bytes_s, int len_s, const unsigned char *bytes_B, int len_B, const unsigned char **bytes_M, int *len_M) {
    BIGNUM *s = BN_bin2bn(bytes_s, len_s, NULL);
    BIGNUM *B = BN_bin2bn(bytes_B, len_B, NULL);
    BIGNUM *v = BN_new();
    BIGNUM *tmp1 = BN_new();
    BIGNUM *tmp2 = BN_new();
    BIGNUM *tmp3 = BN_new();
    BN_CTX *ctx = BN_CTX_new();
    *bytes_M = NULL;
    *len_M = 0;

    int nLen = BN_num_bytes(usr->ng->N);
    BIGNUM *u = H_nn(usr->A, B, nLen);
    BIGNUM *x = calculate_x(s, usr->password, usr->password_len);
    BIGNUM *k = H_nn(usr->ng->N, usr->ng->g, nLen);

    if (BN_num_bits(B) != 0 && BN_num_bits(u) != 0) {
        BN_mod_exp(v, usr->ng->g, x, usr->ng->N, ctx);
        BN_mul(tmp1, u, x, ctx);
        BN_add(tmp2, usr->a, tmp1);
        BN_mod_exp(tmp1, usr->ng->g, x, usr->ng->N, ctx);
        BN_mod_mul(tmp3, k, tmp1, usr->ng->N, ctx);
        BN_mod_sub(tmp1, B, tmp3, usr->ng->N, ctx);
        BN_mod_exp(usr->S, tmp1, tmp2, usr->ng->N, ctx);

        hash_num(usr->S, usr->session_key);
        calculate_M(usr->ng, usr->M, usr->username, s, usr->A, B, usr->session_key, BN_num_bytes(usr->ng->N));
        calculate_H_AMK(usr->H_AMK, usr->A, usr->M, usr->session_key, BN_num_bytes(usr->ng->N));

        *bytes_M = usr->M;
        *len_M = CC_SHA256_DIGEST_LENGTH;
    }

    BN_free(s); BN_free(B); BN_free(u); BN_free(x); BN_free(k);
    BN_free(v); BN_free(tmp1); BN_free(tmp2); BN_free(tmp3);
    BN_CTX_free(ctx);
}

static int srp_user_verify_session(struct SRPUser *usr, const unsigned char *bytes_HAMK) {
    if (memcmp(usr->H_AMK, bytes_HAMK, CC_SHA256_DIGEST_LENGTH) == 0) {
        usr->authenticated = 1;
        return 1;
    }
    return 0;
}

static const unsigned char *srp_user_get_session_key(struct SRPUser *usr) {
    return usr->session_key;
}

static void srp_user_delete(struct SRPUser *usr) {
    if (!usr) return;
    BN_free(usr->a);
    BN_free(usr->A);
    BN_free(usr->S);
    delete_ng(usr->ng);
    if (usr->password) { memset((void *)usr->password, 0, usr->password_len); free((void *)usr->password); }
    free((void *)usr->username);
    if (usr->bytes_A) free((void *)usr->bytes_A);
    free(usr);
}

static const char *twoFactorPromptSMS = "com.podpod123.gsaport.twofactor-prompt-sms";
static const char *twoFactorPromptEmail = "com.podpod123.gsaport.twofactor-prompt-email";
static const char *twoFactorPromptTrusted = "com.podpod123.gsaport.twofactor-prompt-trusted";
static const char *twoFactorCodeNotification = "com.podpod123.gsaport.twofactor-code";
static const char *twoFactorCancelNotification = "com.podpod123.gsaport.twofactor-cancel";
static const char *twoFactorPromptDismissNotification = "com.podpod123.gsaport.twofactor-prompt-dismiss";
static const char *twoFactorIncorrectCodeNotification = "com.podpod123.gsaport.twofactor-incorrect-code";
static NSMutableDictionary *pendingTwoFactorState = nil;
static BOOL twoFactorVerificationCancelled = NO;
static const char *twoFactorIncorrectCodeAckNotification = "com.podpod123.gsaport.twofactor-incorrect-code-ack";
static const char *twoFactorVerifyingCancelNotification = "com.podpod123.gsaport.twofactor-verifying-cancel";
static const char *twoFactorVerifiedNotification = "com.podpod123.gsaport.twofactor-verified";
static int twoFactorCodeNotificationToken = 0, persistentCodeToken = 0, persistentCancelToken = 0, persistentVerifyCancelToken = 0, anisetteErrorToken = 0;

@interface GSAPortTwoFactorPrompt : NSObject <UIAlertViewDelegate>
@end
static UIAlertView *activeTwoFactorAlert = nil;
static GSAPortTwoFactorPrompt *activeTwoFactorPrompt = nil;

@interface GSAPortIncorrectCodeAlertDelegate : NSObject <UIAlertViewDelegate>
@end
static GSAPortIncorrectCodeAlertDelegate *activeIncorrectCodeDelegate = nil;

@implementation GSAPortIncorrectCodeAlertDelegate
- (void)alertView:(UIAlertView *)alertView clickedButtonAtIndex:(NSInteger)buttonIndex {
    notify_post(twoFactorIncorrectCodeAckNotification);
    activeIncorrectCodeDelegate = nil;
}
@end

static UIAlertView *activeVerifyingAlert = nil;
static BOOL verifyingAlertSuppressCancelNotify = NO;

@interface GSAPortVerifyingAlertDelegate : NSObject <UIAlertViewDelegate>
@end
static GSAPortVerifyingAlertDelegate *activeVerifyingDelegate = nil;

@implementation GSAPortVerifyingAlertDelegate
- (void)alertView:(UIAlertView *)alertView clickedButtonAtIndex:(NSInteger)buttonIndex {
    if (!verifyingAlertSuppressCancelNotify) notify_post(twoFactorVerifyingCancelNotification);
    verifyingAlertSuppressCancelNotify = NO;
    activeVerifyingAlert = nil;
    activeVerifyingDelegate = nil;
}
@end

@implementation GSAPortTwoFactorPrompt
- (void)alertView:(UIAlertView *)alertView clickedButtonAtIndex:(NSInteger)buttonIndex {
    if (buttonIndex == alertView.cancelButtonIndex) notify_post(twoFactorCancelNotification);
    else {
        NSString *code = [alertView textFieldAtIndex:0].text;
        if (code.length == 6 && [code rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound) {
            notify_set_state(twoFactorCodeNotificationToken, code.longLongValue);
            notify_post(twoFactorCodeNotification);

            GSAPortVerifyingAlertDelegate *verifyingDelegate = [GSAPortVerifyingAlertDelegate new];
            activeVerifyingDelegate = verifyingDelegate;
            UIAlertView *verifyingAlert = [[UIAlertView alloc] initWithTitle:@"Verifying code..." message:nil delegate:verifyingDelegate cancelButtonTitle:@"Cancel" otherButtonTitles:nil];
            activeVerifyingAlert = verifyingAlert;
            [verifyingAlert show];

            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 40 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
                if (activeVerifyingAlert == verifyingAlert) {
                    [verifyingAlert dismissWithClickedButtonIndex:verifyingAlert.cancelButtonIndex animated:YES];
                    [[[UIAlertView alloc] initWithTitle:@"Verification timed out" message:nil delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil] show];
                }
            });
        } else notify_post(twoFactorCancelNotification);
    }
    activeTwoFactorAlert = nil;
    activeTwoFactorPrompt = nil;
}
@end

static void showVerificationCodePrompt(NSString *message) {
    GSAPortTwoFactorPrompt *prompt = [GSAPortTwoFactorPrompt new];
    activeTwoFactorPrompt = prompt;
    UIAlertView *alert = [[UIAlertView alloc] initWithTitle:@"Apple ID Verification Code Required" message:message delegate:prompt cancelButtonTitle:@"Cancel" otherButtonTitles:@"Verify", nil];
    alert.alertViewStyle = UIAlertViewStylePlainTextInput;
    [alert textFieldAtIndex:0].placeholder = @"Verification Code";
    [alert textFieldAtIndex:0].keyboardType = UIKeyboardTypeNumberPad;
    activeTwoFactorAlert = alert;
    [alert show];
}

static void waitForIncorrectCodeAck(void) {
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    int ackToken = 0;
    notify_register_dispatch(twoFactorIncorrectCodeAckNotification, &ackToken, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^(int token) {
        dispatch_semaphore_signal(sem);
    });
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
    notify_cancel(ackToken);
}

static NSString *base64_encode(NSData *data) {
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    NSUInteger length = data.length;
    const unsigned char *bytes = data.bytes;
    NSUInteger outLen = 4 * ((length + 2) / 3);
    char *out = (char *)malloc(outLen + 1);
    NSUInteger i, j;
    for (i = 0, j = 0; i < length;) {
        uint32_t octet_a = i < length ? bytes[i++] : 0;
        uint32_t octet_b = i < length ? bytes[i++] : 0;
        uint32_t octet_c = i < length ? bytes[i++] : 0;
        uint32_t triple = (octet_a << 16) | (octet_b << 8) | octet_c;
        out[j++] = table[(triple >> 18) & 0x3F];
        out[j++] = table[(triple >> 12) & 0x3F];
        out[j++] = table[(triple >> 6) & 0x3F];
        out[j++] = table[triple & 0x3F];
    }
    NSUInteger mod = length % 3;
    if (mod == 1) { out[outLen - 1] = '='; out[outLen - 2] = '='; }
    else if (mod == 2) { out[outLen - 1] = '='; }
    out[outLen] = '\0';
    NSString *result = [NSString stringWithUTF8String:out];
    free(out);
    return result;
}

static NSData *base64_decode(NSString *input) {
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const char *in = [input UTF8String];
    NSUInteger inLen = strlen(in);
    while (inLen > 0 && in[inLen - 1] == '=') inLen--;
    NSUInteger outLen = (inLen * 3) / 4;
    unsigned char *out = (unsigned char *)malloc(outLen + 3);
    NSUInteger i, j = 0;
    uint32_t buffer = 0;
    int bits = 0;
    for (i = 0; i < inLen; i++) {
        const char *p = strchr(table, in[i]);
        if (!p) continue;
        int val = (int)(p - table);
        buffer = (buffer << 6) | val;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[j++] = (buffer >> bits) & 0xFF;
        }
    }
    NSData *result = [NSData dataWithBytes:out length:j];
    free(out);
    return result;
}

// in case any values or null in the response because of a backend error/timeout
static BOOL anisetteResponseIsValid(NSDictionary *resp) {
    if (![resp isKindOfClass:[NSDictionary class]]) return NO;
    for (NSString *key in resp) {
        id value = resp[key];
        if ([value isKindOfClass:[NSNull class]]) return NO;
    }
    id otp = resp[@"X-Apple-I-MD"];
    id mid = resp[@"X-Apple-I-MD-M"];
    return [otp isKindOfClass:[NSString class]] && [(NSString *)otp length] > 0 && [mid isKindOfClass:[NSString class]] && [(NSString *)mid length] > 0;
}

static const char *anisetteErrorNotification = "com.podpod123.gsaport.anisette-error";

static NSString *anisetteErrorStringForCode(NSInteger code) {
    switch (code) {
        // errors from my anisette server
        case 1: return @"general anisette service error";
        case 2: return @"anisette service rejected the token. please ensure that you got GSAPort from a legitimate source and updated!";
        case 3: return @"anisette request key is malformed, server doesn't like it. this should never be the case; please make sure your copy of GSAPort is legit and up-to-date.";
        case 4: return @"anisette key expired, please check your device's date and time";
        case 5: return @"anisette signature failed verification. GSAPort may be outdated, or not from a trustworthy source.";
        case 6: return @"anisette server environment mismatch checks after max attempts, please try again. gsa has not been requested from your device yet, so your account will not get locked if you keep trying.";

        // errors from gsa. these do not match the actual error codes. i am starting from 10001 to leave room for my custom error codes.
        case 10001: return @"gsa (init) has reported that your apple account has been locked for security reasons";
        case 10002: return @"gsa (init) thinks there is an environment mismatch. please retry the request a couple times. if the issue continues, please contact me (Pod)!";
        case 10003: return @"unknown gsa init error! check console logs for more details!";
        case 10004: return @"gsa (complete) has reported that your apple account has been locked for security reasons";
        case 10005: return @"gsa (complete) thinks there is an environment mismatch. this is extremely rare on the complete stage. if the issue continues, please contact me (Pod)!";
        case 10006: return @"unknown gsa complete error! check console logs for more details!";
        case 10007: return @"gsa (init) reported error 20970, so the request is probably lacking some required data. please check that GSAPort is on the latest version. contact me (Pod) if the issue continues!";
        case 10008: return @"gsa (complete) reported error 20970, so the request is probably lacking some required data. this is very rare on the complete stage. contact me (Pod) if the issue continues!";

        default: return nil;
    }
}

static BOOL anisetteParseErrorCode(NSData *data, NSInteger *outCode) {
    if (!data) return NO;
    NSString *trimmed = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (![trimmed hasPrefix:@"-"]) return NO;
    NSCharacterSet *notDigits = [[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet];
    if ([[trimmed substringFromIndex:1] rangeOfCharacterFromSet:notDigits].location != NSNotFound) return NO;
    if (outCode) *outCode = [trimmed integerValue];
    return YES;
}

static void showAnisetteErrorAlert(NSInteger code) {
    notify_set_state(anisetteErrorToken, (uint64_t)code);
    notify_post(anisetteErrorNotification);
}

// get ani from my server
static NSDictionary *fetchAnisetteFresh(void) {
    io_service_t platformExpert = IOServiceGetMatchingService(kIOMasterPortDefault, IOServiceMatching("IOPlatformExpertDevice")); // so my server can keep track of which physical device is assigned which machine identity
    CFStringRef uuidCf = (CFStringRef)IORegistryEntryCreateCFProperty(platformExpert, CFSTR(kIOPlatformUUIDKey), kCFAllocatorDefault, 0);
    NSString *deviceUuid = (__bridge_transfer NSString *)uuidCf;
    IOObjectRelease(platformExpert);
    NSLog(@"[GSAPort] getting anisette; uuid is %@", deviceUuid);
    uint32_t t = (uint32_t)([[NSDate date] timeIntervalSince1970] + 90.0);
    uint8_t tbytes[4] = {(uint8_t)(t & 0xFF), (uint8_t)((t >> 8) & 0xFF), (uint8_t)((t >> 16) & 0xFF), (uint8_t)((t >> 24) & 0xFF)};
    NSString *hostAndPath = [NSString stringWithFormat:@"icloud.podpod123.com/anisette.php?%@", deviceUuid];
    NSString *secret = @ANISETTE_SECRET; // no secret for you
    NSMutableData *round1Input = [NSMutableData dataWithBytes:tbytes length:4];
    [round1Input appendData:[hostAndPath dataUsingEncoding:NSUTF8StringEncoding]];
    [round1Input appendData:[secret dataUsingEncoding:NSUTF8StringEncoding]];
    unsigned char round1[CC_MD5_DIGEST_LENGTH];
    CC_MD5(round1Input.bytes, (CC_LONG)round1Input.length, round1);
    NSMutableData *round2Input = [NSMutableData dataWithData:[secret dataUsingEncoding:NSUTF8StringEncoding]];
    [round2Input appendBytes:round1 length:CC_MD5_DIGEST_LENGTH];
    unsigned char round2[CC_MD5_DIGEST_LENGTH];
    CC_MD5(round2Input.bytes, (CC_LONG)round2Input.length, round2);
    NSMutableString *podkeyHex = [NSMutableString string];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) [podkeyHex appendFormat:@"%02x", round2[i]];
    NSString *podkey = [NSString stringWithFormat:@"%u_%@", t, podkeyHex];
    const char *uuidC = [deviceUuid UTF8String];
    unsigned char tkBytes[CC_MD5_DIGEST_LENGTH];
    CC_MD5(uuidC, (CC_LONG)strlen(uuidC), tkBytes);
    NSMutableString *tk = [NSMutableString string];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) [tk appendFormat:@"%02x", tkBytes[i]];

    NSMutableURLRequest *anisetteReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://icloud.podpod123.com/anisette.php"]];
    anisetteReq.timeoutInterval = 40.0;
    [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:anisetteReq];
    [anisetteReq setValue:deviceUuid forHTTPHeaderField:@"X-Device-Uuid"];
    [anisetteReq setValue:tk forHTTPHeaderField:@"tk"];
    [anisetteReq setValue:podkey forHTTPHeaderField:@"podkey"];
    NSURLResponse *anisetteResponse = nil;
    NSError *anisetteError = nil;
    NSData *anisetteData = [NSURLConnection sendSynchronousRequest:anisetteReq returningResponse:&anisetteResponse error:&anisetteError];
    NSInteger errorCode = 0;
    if (anisetteParseErrorCode(anisetteData, &errorCode)) {
        showAnisetteErrorAlert((errorCode >= -6 && errorCode <= -1) ? -errorCode : 1);
        return nil;
    }
    NSDictionary *resp = (anisetteData && !anisetteError) ? [NSJSONSerialization JSONObjectWithData:anisetteData options:0 error:nil] : nil;
    if (anisetteResponseIsValid(resp)) return resp;
    NSLog(@"[GSAPort] anisette response is bad, retrying: %@", resp);
    [NSThread sleepForTimeInterval:1.0];
    anisetteData = [NSURLConnection sendSynchronousRequest:anisetteReq returningResponse:&anisetteResponse error:&anisetteError];
    if (anisetteParseErrorCode(anisetteData, &errorCode)) {
        showAnisetteErrorAlert((errorCode >= -6 && errorCode <= -1) ? -errorCode : 1);
        return nil;
    }
    resp = (anisetteData && !anisetteError) ? [NSJSONSerialization JSONObjectWithData:anisetteData options:0 error:nil] : nil;
    if (anisetteResponseIsValid(resp)) return resp;
    else {
        NSLog(@"[GSAPort] anisette response is still not good, i give up");
        return nil;
    }
}

static BOOL trySubmitTwoFactorCode(NSDictionary *pendState, NSString *code) {
    NSString *combined = [NSString stringWithFormat:@"%@:%@", pendState[@"dsid"], pendState[@"idmsToken"]];
    NSString *identityToken = base64_encode([combined dataUsingEncoding:NSUTF8StringEncoding]);

    NSDictionary *submitCpd = fetchAnisetteFresh();
    if (!submitCpd) {
        NSLog(@"[GSAPort] no anisette for code submission");
        return NO;
    }

    BOOL isSMS = [pendState[@"method"] isEqualToString:@"sms"];
    BOOL isEmail = [pendState[@"method"] isEqualToString:@"email"];

    NSString *submitURL = isSMS ? @"https://gsa.apple.com/auth/verify/phone/securitycode?referrer=/auth" : isEmail ? @"https://gsa.apple.com/auth/verify/email/securitycode" : @"https://gsa.apple.com/grandslam/GsService2/validate";
    NSMutableURLRequest *submitReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:submitURL]];
    [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:submitReq];
    [submitReq setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Content-Type"];
    [submitReq setValue:submitCpd[@"User-Agent"] forHTTPHeaderField:@"User-Agent"];
    [submitReq setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Accept"];
    [submitReq setValue:@"en-us" forHTTPHeaderField:@"Accept-Language"];
    [submitReq setValue:identityToken forHTTPHeaderField:@"X-Apple-Identity-Token"];
    [submitReq setValue:@"com.apple.gs.xcode.auth" forHTTPHeaderField:@"X-Apple-App-Info"];
    [submitReq setValue:@"11.2 (11B41)" forHTTPHeaderField:@"X-Xcode-Version"];
    [submitReq setValue:submitCpd[@"X-MMe-Client-Info"] forHTTPHeaderField:@"X-MMe-Client-Info"];
    if (submitCpd) { for (NSString *key in submitCpd) [submitReq setValue:submitCpd[key] forHTTPHeaderField:key]; }
    if (isSMS) {
        submitReq.HTTPMethod = @"POST";
        [submitReq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        [submitReq setValue:@"application/json" forHTTPHeaderField:@"Accept"];
        if ([pendState[@"smsCookie"] length] > 0) [submitReq setValue:[NSString stringWithFormat:@"aa=%@", pendState[@"smsCookie"]] forHTTPHeaderField:@"Cookie"];
        NSDictionary *smsBody = @{@"securityCode": @{@"code": code}, @"phoneNumber": @{@"id": @([pendState[@"phoneId"] integerValue])}, @"mode": @"sms"};
        submitReq.HTTPBody = [NSJSONSerialization dataWithJSONObject:smsBody options:0 error:nil];
    } else if (isEmail) {
        submitReq.HTTPMethod = @"POST";
        [submitReq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        [submitReq setValue:@"application/json" forHTTPHeaderField:@"Accept"];
        if ([pendState[@"emailCookie"] length] > 0) [submitReq setValue:[NSString stringWithFormat:@"aa=%@", pendState[@"emailCookie"]] forHTTPHeaderField:@"Cookie"];
        NSMutableDictionary *secCode = [pendState[@"emailSecCode"] mutableCopy] ?: [NSMutableDictionary dictionary];
        secCode[@"code"] = code;
        NSDictionary *emailBody = @{@"emailAddress": @{@"id": pendState[@"emailAddrId"] ?: @1}, @"id": pendState[@"emailId"], @"securityCode": secCode};
        submitReq.HTTPBody = [NSJSONSerialization dataWithJSONObject:emailBody options:0 error:nil];
    } else {
        [submitReq setValue:code forHTTPHeaderField:@"security-code"];
    }

    NSURLResponse *submitResponse = nil;
    NSError *submitError = nil;
    NSData *submitData = sendRequestFreshConnection(submitReq, &submitResponse, &submitError);
    NSHTTPURLResponse *submitHttp = (NSHTTPURLResponse *)submitResponse;

    id submitResp = submitData ? [NSPropertyListSerialization propertyListWithData:submitData options:0 format:NULL error:nil] : nil;
    if (!submitResp) submitResp = submitData ? [NSJSONSerialization JSONObjectWithData:submitData options:0 error:nil] : nil;
    NSInteger submitEc = ([submitResp isKindOfClass:[NSDictionary class]]) ? [submitResp[@"ec"] integerValue] : 0;
    return !((submitHttp.statusCode != 200) || (submitEc == -21669)); // on trusted device code validation, in correct codes get 200 but the -21669 error code in the response. for phone/email, the http status changes.
}

static void handleTwoFactorCodeSubmission(NSString *code) {
    NSDictionary *pendState = pendingTwoFactorState;
    if (!pendState) return;
    twoFactorVerificationCancelled = NO;
    BOOL success = trySubmitTwoFactorCode(pendState, code);
    if (twoFactorVerificationCancelled) {
        NSLog(@"[GSAPort] verification was either cancelled or timed out, discarding result");
        return;
    }
    if (success) {
        pendingTwoFactorState = nil;
        notify_post(twoFactorVerifiedNotification);
        return;
    }
    NSLog(@"[GSAPort] incorrect verification code!");
    notify_post(twoFactorIncorrectCodeNotification);
    waitForIncorrectCodeAck();
    notify_post([pendState[@"method"] isEqualToString:@"sms"] ? twoFactorPromptSMS : [pendState[@"method"] isEqualToString:@"email"] ? twoFactorPromptEmail : twoFactorPromptTrusted);
}

static NSMutableURLRequest *buildForwardedRequest(NSURL *url, NSString *method, NSData *body, NSURLRequest *headerSource) {
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:req];
    req.HTTPMethod = method;
    req.HTTPBody = body;
    for (NSString *key in headerSource.allHTTPHeaderFields) {
        [req setValue:[headerSource valueForHTTPHeaderField:key] forHTTPHeaderField:key];
    }
    return req;
}

// nsurlprotcol is such a janky way to do this but honestly what else is there? hooking the functions and stuff would take too much time to disassemble and analyze.
@interface GSAPortProtocol : NSURLProtocol
@end

@implementation GSAPortProtocol

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    if ([NSURLProtocol propertyForKey:@"GSAPortHandled" inRequest:request]) return NO;
    NSString *host = request.URL.host;
    NSString *path = request.URL.path;
    if ([host isEqualToString:@"setup.icloud.com"]) {
        if ([path isEqualToString:@"/setup/login_or_create_account"]) return YES;
        if ([path isEqualToString:@"/setup/iosbuddy/loginDelegates"]) return YES;
        if ([path isEqualToString:@"/setup/get_account_settings"]) return YES;
        if ([path isEqualToString:@"/setup/authenticate/$APPLE_ID$"]) return YES;
        if ([path isEqualToString:@"/setup/fmipauthenticate/$APPLE_ID$"]) return YES;
    }
    if ([host isEqualToString:@"profile.ess.apple.com"] && [path isEqualToString:@"/WebObjects/VCProfileService.woa/wa/authenticateUser"]) return YES;
    if ([host isEqualToString:@"profile.gc.apple.com"] && [path isEqualToString:@"/WebObjects/GKProfileService.woa/wa/authenticateUser"]) return YES;
    if ([host hasSuffix:@"fmipmobile.icloud.com"] && [path rangeOfString:@"/fmipservice/device/"].location != NSNotFound && [path hasSuffix:@"/initClient"]) return YES;
    return NO;
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    if (request.HTTPBodyStream && !request.HTTPBody) {
        NSMutableURLRequest *req = [request mutableCopy];
        NSInputStream *stream = request.HTTPBodyStream;
        NSMutableData *data = [NSMutableData data];
        [stream open];
        uint8_t buf[4096];
        NSInteger size;
        while ((size = [stream read:buf maxLength:sizeof(buf)]) > 0) [data appendBytes:buf length:size];
        [stream close];
        req.HTTPBody = data;
        return req;
    }
    return request;
}

- (void)stopLoading {
}

- (void)startLoading {
    NSURLRequest *request = self.request;
    NSString *path = request.URL.path;
    NSString *host = request.URL.host;
    BOOL isICloudLogin = [host isEqualToString:@"setup.icloud.com"] && [path isEqualToString:@"/setup/login_or_create_account"];
    BOOL isLoginDelegates = [host isEqualToString:@"setup.icloud.com"] && [path isEqualToString:@"/setup/iosbuddy/loginDelegates"];
    BOOL isIMFT = [host isEqualToString:@"profile.ess.apple.com"] && [path isEqualToString:@"/WebObjects/VCProfileService.woa/wa/authenticateUser"];
    BOOL isGC = [host isEqualToString:@"profile.gc.apple.com"] && [path isEqualToString:@"/WebObjects/GKProfileService.woa/wa/authenticateUser"];
    BOOL isFMIPInit = [host hasSuffix:@"fmipmobile.icloud.com"] && [path rangeOfString:@"/fmipservice/device/"].location != NSNotFound && [path hasSuffix:@"/initClient"];
    BOOL isAccountSettingsDirect = [host isEqualToString:@"setup.icloud.com"] && [path isEqualToString:@"/setup/get_account_settings"];
    BOOL accountSettingsHasPlaintextCreds = NO; // to patch the verify your account shit on ios 7 because it likes to send plaintext credentials to get_account_settings
    if (isAccountSettingsDirect) {
        NSString *asAuthHeader = [request valueForHTTPHeaderField:@"Authorization"];
        if ([asAuthHeader hasPrefix:@"Basic "]) {
            NSData *asDecoded = base64_decode([asAuthHeader substringFromIndex:6]);
            NSString *asDecodedStr = [[NSString alloc] initWithData:asDecoded encoding:NSUTF8StringEncoding];
            NSRange asColonRange = [asDecodedStr rangeOfString:@":"];
            if (asColonRange.location != NSNotFound) {
                NSString *asUsername = [asDecodedStr substringToIndex:asColonRange.location];
                if ([asUsername rangeOfString:@"@"].location != NSNotFound) accountSettingsHasPlaintextCreds = YES;
            }
        }
    }
    BOOL isBrokenAuthenticateURL = [host isEqualToString:@"setup.icloud.com"] && [path isEqualToString:@"/setup/authenticate/$APPLE_ID$"];
    BOOL isBrokenFMIPAuthenticateURL = [host isEqualToString:@"setup.icloud.com"] && [path isEqualToString:@"/setup/fmipauthenticate/$APPLE_ID$"];
    NSLog(@"[GSAPort] url: %@", request.URL.absoluteString);

    if (isAccountSettingsDirect && !accountSettingsHasPlaintextCreds) {
        NSOperationQueue *asQueue = [[NSOperationQueue alloc] init];
        [asQueue addOperationWithBlock:^{
            NSMutableURLRequest *reqAS = buildForwardedRequest(request.URL, request.HTTPMethod, request.HTTPBody, request);
            NSURLResponse *responseAS = nil;
            NSError *errorAS = nil;
            NSData *dataAS = [NSURLConnection sendSynchronousRequest:reqAS returningResponse:&responseAS error:&errorAS];
            NSHTTPURLResponse *httpResponseAS = (NSHTTPURLResponse *)responseAS;
            if (!httpResponseAS && dataAS) {
                httpResponseAS = [[NSHTTPURLResponse alloc] initWithURL:request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            }

            if (!dataAS) {
                NSHTTPURLResponse *failResponseAS = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:502 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponseAS cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            [self.client URLProtocol:self didReceiveResponse:httpResponseAS cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocol:self didLoadData:dataAS];
            [self.client URLProtocolDidFinishLoading:self];
        }];
        return;
    }

    NSString *username = nil;
    NSString *submittedPassword = nil;
    NSData *originalBody = gunzipData(request.HTTPBody);

    if (isICloudLogin || isFMIPInit || isBrokenAuthenticateURL || isBrokenFMIPAuthenticateURL || accountSettingsHasPlaintextCreds) {
        NSString *authHeader = [request valueForHTTPHeaderField:@"Authorization"];
        if ([authHeader hasPrefix:@"Basic "]) {
            NSData *decoded = base64_decode([authHeader substringFromIndex:6]);
            NSString *decodedStr = [[NSString alloc] initWithData:decoded encoding:NSUTF8StringEncoding];
            NSRange colonRange = [decodedStr rangeOfString:@":"];
            if (colonRange.location != NSNotFound) {
                username = [decodedStr substringToIndex:colonRange.location];
                submittedPassword = [decodedStr substringFromIndex:colonRange.location + 1];
            }
        }
    } else {
        NSDictionary *bodyDict = [NSPropertyListSerialization propertyListWithData:originalBody options:0 format:NULL error:nil];
        username = bodyDict[isLoginDelegates ? @"apple-id" : @"username"];
        submittedPassword = bodyDict[@"password"];
    }

    if (!username || !submittedPassword) {
        NSHTTPURLResponse *response400 = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:400 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
        [self.client URLProtocol:self didReceiveResponse:response400 cacheStoragePolicy:NSURLCacheStorageNotAllowed];
        [self.client URLProtocolDidFinishLoading:self];
        return;
    }

    NSLog(@"[GSAPort] read user/pass");

    // some really old poorly made code that checks for a stale username or something. i don't exactly remember what this is for. keeping it in so nothing breaks.
    if (isFMIPInit && username.length > 0 && [username rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound) {
        NSOperationQueue *cachedQueue = [[NSOperationQueue alloc] init];
        [cachedQueue addOperationWithBlock:^{
            NSData *rewrittenBodyC = originalBody;
            if (originalBody) {
                id parsedC = [NSJSONSerialization JSONObjectWithData:originalBody options:0 error:nil];
                if ([parsedC isKindOfClass:[NSDictionary class]]) {
                    NSMutableDictionary *bodyDictC = [parsedC mutableCopy];
                    if ([bodyDictC[@"clientContext"] isKindOfClass:[NSDictionary class]]) {
                        NSMutableDictionary *clientContextC = [bodyDictC[@"clientContext"] mutableCopy];
                        clientContextC[@"osVersion"] = @"9.0";
                        clientContextC[@"appVersion"] = @"5.0";
                        bodyDictC[@"clientContext"] = clientContextC;
                        NSData *reserializedC = [NSJSONSerialization dataWithJSONObject:bodyDictC options:0 error:nil];
                        if (reserializedC) rewrittenBodyC = reserializedC;
                    }
                }
            }

            NSMutableURLRequest *reqC = buildForwardedRequest(request.URL, request.HTTPMethod, rewrittenBodyC, request);
            if ([request valueForHTTPHeaderField:@"X-Apple-Find-API-Ver"]) {
                [reqC setValue:@"3.0" forHTTPHeaderField:@"X-Apple-Find-API-Ver"];
            }

            NSURLResponse *responseC = nil;
            NSError *errorC = nil;
            NSData *dataC = [NSURLConnection sendSynchronousRequest:reqC returningResponse:&responseC error:&errorC];
            NSHTTPURLResponse *httpResponseC = (NSHTTPURLResponse *)responseC;
            if (!httpResponseC && dataC) {
                httpResponseC = [[NSHTTPURLResponse alloc] initWithURL:request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            }

            if (!dataC) {
                NSHTTPURLResponse *failResponseC = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:502 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponseC cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            [self.client URLProtocol:self didReceiveResponse:httpResponseC cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocol:self didLoadData:dataC];
            [self.client URLProtocolDidFinishLoading:self];
        }];
        return;
    }

    NSOperationQueue *queue = [[NSOperationQueue alloc] init];
    [queue addOperationWithBlock:^{
        NSString *realPassword = submittedPassword;
        NSDictionary *cpd = fetchAnisetteFresh();
        if (!cpd) {
            NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        struct SRPUser *usr = srp_user_new([username UTF8String], (const unsigned char *)"", 0);
        const unsigned char *bytesA = NULL;
        int lenA = 0;
        srp_user_start_authentication(usr, &bytesA, &lenA);
        NSData *aData = [NSData dataWithBytes:bytesA length:lenA];

        NSMutableDictionary *initInner = [NSMutableDictionary dictionaryWithDictionary:@{@"A2k": aData, @"ps": @[@"s2k", @"s2k_fo"], @"u": username, @"o": @"init", @"capp": @"Xcode"}];
        NSMutableDictionary *cpdForBody = [cpd mutableCopy];
        [cpdForBody removeObjectForKey:@"User-Agent"];
        initInner[@"cpd"] = cpdForBody;
        NSData *initPlistData = [NSPropertyListSerialization dataWithPropertyList:@{@"Header": @{@"Version": @"1.0.1"}, @"Request": initInner} format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
        NSMutableURLRequest *initReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://gsa.apple.com/grandslam/GsService2"]];
        [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:initReq];
        initReq.HTTPMethod = @"POST";
        initReq.HTTPBody = initPlistData;
        [initReq setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Content-Type"];
        [initReq setValue:@"*/*" forHTTPHeaderField:@"Accept"];
        [initReq setValue:cpd[@"User-Agent"] forHTTPHeaderField:@"User-Agent"];
        [initReq setValue:cpd[@"X-MMe-Client-Info"] forHTTPHeaderField:@"X-MMe-Client-Info"];
        [initReq setValue:cpd[@"X-Apple-I-MD-M"] forHTTPHeaderField:@"X-Apple-I-MD-M"];
        [initReq setValue:cpd[@"X-Mme-Device-Id"] forHTTPHeaderField:@"X-Mme-Device-Id"];
        if (cpd) { for (NSString *key in cpd) [initReq setValue:cpd[key] forHTTPHeaderField:key]; }
        NSLog(@"[GSAPort] making gsa init request");
        NSURLResponse *initResponse = nil;
        NSError *initError = nil;
        NSData *initData = nil;
        for (int initAttempt = 0; initAttempt < 5; initAttempt++) {
            initData = sendRequestFreshConnection(initReq, &initResponse, &initError);
            NSHTTPURLResponse *initHttpResponse = (NSHTTPURLResponse *)initResponse;
            if (initHttpResponse.statusCode != 503 || initAttempt == 4) break;
            sleep(7);
        }
        NSDictionary *initResp = initData ? [NSPropertyListSerialization propertyListWithData:initData options:0 format:NULL error:nil][@"Response"] : nil;
        NSDictionary *initStatus = initResp[@"Status"];
        long initEc = [initStatus[@"ec"] integerValue];
        if (initEc != 0) {
            NSLog(@"[GSAPort] gsa init error: ec=%ld, em=%@", initEc, initStatus[@"em"]);
            if (initEc == -20209) showAnisetteErrorAlert(10001);
            else if (initEc == -29004) showAnisetteErrorAlert(10002);
            else if (initEc == -20970) showAnisetteErrorAlert(10007);
            else showAnisetteErrorAlert(10003);
        }

        if (!initResp || !initResp[@"sp"]) {
            srp_user_delete(usr);
            NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        NSData *salt = initResp[@"s"];
        NSInteger iterations = [initResp[@"i"] integerValue];
        NSString *protocol = initResp[@"sp"];
        NSData *bData = initResp[@"B"];
        NSString *continuation = initResp[@"c"];

        unsigned char shaDigest[CC_SHA256_DIGEST_LENGTH];
        const char *pwUTF8 = [realPassword UTF8String];
        CC_SHA256(pwUTF8, (CC_LONG)strlen(pwUTF8), shaDigest);
        NSData *pInput;
        if ([protocol isEqualToString:@"s2k_fo"]) {
            NSMutableString *hex = [NSMutableString string];
            for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", shaDigest[i]];
            pInput = [hex dataUsingEncoding:NSUTF8StringEncoding];
        } else {
            pInput = [NSData dataWithBytes:shaDigest length:CC_SHA256_DIGEST_LENGTH];
        }
        unsigned char derivedKey[32];
        CCKeyDerivationPBKDF(kCCPBKDF2, pInput.bytes, pInput.length, salt.bytes, salt.length, kCCPRFHmacAlgSHA256, (uint)iterations, derivedKey, sizeof(derivedKey));
        srp_user_set_password(usr, derivedKey, sizeof(derivedKey));

        const unsigned char *bytesM = NULL;
        int lenM = 0;
        srp_user_process_challenge(usr, salt.bytes, (int)salt.length, bData.bytes, (int)bData.length, &bytesM, &lenM);
        if (!bytesM) {
            srp_user_delete(usr);
            NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }
        NSData *mData = [NSData dataWithBytes:bytesM length:lenM];

        NSMutableDictionary *completeInner = [NSMutableDictionary dictionaryWithDictionary:@{@"c": continuation, @"M1": mData, @"u": username, @"o": @"complete", @"capp": @"Xcode"}];
        NSMutableDictionary *cpdCompleteForBody = [cpd mutableCopy];
        [cpdCompleteForBody removeObjectForKey:@"User-Agent"];
        completeInner[@"cpd"] = cpdCompleteForBody;
        NSData *completePlistData = [NSPropertyListSerialization dataWithPropertyList:@{@"Header": @{@"Version": @"1.0.1"}, @"Request": completeInner} format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
        NSDictionary *cpdComplete = cpd;
        sleep(1);

        NSMutableURLRequest *completeReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://gsa.apple.com/grandslam/GsService2"]];
        [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:completeReq];
        completeReq.HTTPMethod = @"POST";
        completeReq.HTTPBody = completePlistData;
        [completeReq setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Content-Type"];
        [completeReq setValue:@"*/*" forHTTPHeaderField:@"Accept"];
        [completeReq setValue:cpdComplete[@"User-Agent"] forHTTPHeaderField:@"User-Agent"];
        [completeReq setValue:cpdComplete[@"X-MMe-Client-Info"] forHTTPHeaderField:@"X-MMe-Client-Info"];
        [completeReq setValue:cpdComplete[@"X-Apple-I-MD-M"] forHTTPHeaderField:@"X-Apple-I-MD-M"];
        [completeReq setValue:cpdComplete[@"X-Mme-Device-Id"] forHTTPHeaderField:@"X-Mme-Device-Id"];
        if (cpdComplete) { for (NSString *key in cpdComplete) [completeReq setValue:cpdComplete[key] forHTTPHeaderField:key]; }
        NSLog(@"[GSAPort] making gsa complete request");
        NSURLResponse *completeResponse = nil;
        NSError *completeError = nil;
        NSData *completeData = nil;
        for (int completeAttempt = 0; completeAttempt < 5; completeAttempt++) {
            completeData = sendRequestFreshConnection(completeReq, &completeResponse, &completeError);
            NSHTTPURLResponse *completeHttpResponse = (NSHTTPURLResponse *)completeResponse;
            if (completeHttpResponse.statusCode != 503 || completeAttempt == 4) break;
            sleep(7);
        }
        NSDictionary *completeResp = completeData ? [NSPropertyListSerialization propertyListWithData:completeData options:0 format:NULL error:nil][@"Response"] : nil;
        NSDictionary *completeStatus = completeResp[@"Status"];
        long completeEc = [completeStatus[@"ec"] integerValue];
        if (completeEc != 0) {
            NSLog(@"[GSAPort] gsa complete error: ec=%ld, em=%@", completeEc, completeStatus[@"em"]);
            if (completeEc == -20209) showAnisetteErrorAlert(10004);
            else if (completeEc == -29004) showAnisetteErrorAlert(10005);
            else if (completeEc == -20970) showAnisetteErrorAlert(10008);
            else if (completeEc != -22406) showAnisetteErrorAlert(10006);
        }

        if (!completeResp) {
            srp_user_delete(usr);
            NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        NSData *m2Data = completeResp[@"M2"];
        if (!m2Data) {
            srp_user_delete(usr);
            if (isGC) {
                NSString *gcFailXML = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple Computer//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>status</key><integer>5012</integer><key>message</key><string>status = 5012, INVALID NAME OR PASSWORD</string></dict></plist>"; // obtained from authenticateUser's response if you just send it anything non-gsa
                NSData *gcFailData = [gcFailXML dataUsingEncoding:NSUTF8StringEncoding];
                NSHTTPURLResponse *gcFailResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Type": @"application/x-apple-plist"}];
                [self.client URLProtocol:self didReceiveResponse:gcFailResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocol:self didLoadData:gcFailData];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }
            if (isLoginDelegates) {
                NSString *loginDelegatesFailXML = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>status-message</key><string>We can not process your request, please try again later.</string><key>status</key><integer>1</integer></dict></plist>"; // somehow loginDelegates detects if you're entering plain credentials vs a PET, even if the PET is invalid. anyways, seems like status is the more important one here. this is the response when you modify a few characters of the PET to invalidate it.
                NSData *loginDelegatesFailData = [loginDelegatesFailXML dataUsingEncoding:NSUTF8StringEncoding];
                NSHTTPURLResponse *loginDelegatesFailResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Type": @"application/xml; charset=UTF-8"}];
                [self.client URLProtocol:self didReceiveResponse:loginDelegatesFailResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocol:self didLoadData:loginDelegatesFailData];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }
            NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }
        if (!srp_user_verify_session(usr, m2Data.bytes)) {
            srp_user_delete(usr);
            if (isGC) {
                NSString *gcFailXML = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple Computer//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>status</key><integer>5012</integer><key>message</key><string>status = 5012, INVALID NAME OR PASSWORD</string></dict></plist>"; // obtained from authenticateUser's response if you just send it anything non-gsa
                NSData *gcFailData = [gcFailXML dataUsingEncoding:NSUTF8StringEncoding];
                NSHTTPURLResponse *gcFailResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Type": @"application/x-apple-plist"}];
                [self.client URLProtocol:self didReceiveResponse:gcFailResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocol:self didLoadData:gcFailData];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }
            if (isLoginDelegates) {
                NSString *loginDelegatesFailXML = @"<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>status-message</key><string>We can not process your request, please try again later.</string><key>status</key><integer>1</integer></dict></plist>"; // somehow loginDelegates detects if you're entering plain credentials vs a PET, even if the PET is invalid. anyways, seems like status is the more important one here. this is the response when you modify a few characters of the PET to invalidate it.
                NSData *loginDelegatesFailData = [loginDelegatesFailXML dataUsingEncoding:NSUTF8StringEncoding];
                NSHTTPURLResponse *loginDelegatesFailResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Type": @"application/xml; charset=UTF-8"}];
                [self.client URLProtocol:self didReceiveResponse:loginDelegatesFailResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocol:self didLoadData:loginDelegatesFailData];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }
            NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }
        NSData *sessionKey = [NSData dataWithBytes:srp_user_get_session_key(usr) length:CC_SHA256_DIGEST_LENGTH];
        srp_user_delete(usr);

        unsigned char extraKeyMac[CC_SHA256_DIGEST_LENGTH];
        unsigned char extraIvMac[CC_SHA256_DIGEST_LENGTH];
        NSData *keyLabel = [@"extra data key:" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *ivLabel = [@"extra data iv:" dataUsingEncoding:NSUTF8StringEncoding];
        CCHmac(kCCHmacAlgSHA256, sessionKey.bytes, sessionKey.length, keyLabel.bytes, keyLabel.length, extraKeyMac);
        CCHmac(kCCHmacAlgSHA256, sessionKey.bytes, sessionKey.length, ivLabel.bytes, ivLabel.length, extraIvMac);

        NSData *spdEncrypted = completeResp[@"spd"];
        size_t outLen = 0;
        NSMutableData *outData = [NSMutableData dataWithLength:spdEncrypted.length + kCCBlockSizeAES128];
        CCCryptorStatus cryptStatus = CCCrypt(kCCDecrypt, kCCAlgorithmAES128, kCCOptionPKCS7Padding, extraKeyMac, CC_SHA256_DIGEST_LENGTH, extraIvMac, spdEncrypted.bytes, spdEncrypted.length, outData.mutableBytes, outData.length, &outLen);
        if (cryptStatus != kCCSuccess) {
            NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }
        NSData *rawSpd = [outData subdataWithRange:NSMakeRange(0, outLen)];

        NSMutableData *wrapped = [NSMutableData data];
        [wrapped appendData:[@"<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\">" dataUsingEncoding:NSUTF8StringEncoding]];
        [wrapped appendData:rawSpd];
        [wrapped appendData:[@"</plist>" dataUsingEncoding:NSUTF8StringEncoding]];
        NSDictionary *spd = [NSPropertyListSerialization propertyListWithData:wrapped options:0 format:NULL error:nil];

        if (!spd) {
            NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        NSLog(@"[GSAPort] decrypted spd");
        NSDictionary *statusDict = completeResp[@"Status"];
        NSInteger hsc = [statusDict[@"hsc"] integerValue];

        NSString *au = statusDict[@"au"];
        if (hsc == 409 || [au isEqualToString:@"trustedDeviceSecondaryAuth"] || [au isEqualToString:@"secondaryAuth"]) {
            NSLog(@"[GSAPort] verification code required");
            NSMutableDictionary *pend = [NSMutableDictionary dictionary];
            NSString *dsid2fa = spd[@"adsid"];
            NSString *idmsToken2fa = spd[@"GsIdmsToken"];
            NSString *combined2fa = [NSString stringWithFormat:@"%@:%@", dsid2fa, idmsToken2fa];
            NSString *identityToken2fa = base64_encode([combined2fa dataUsingEncoding:NSUTF8StringEncoding]);

            NSDictionary *triggerCpd = fetchAnisetteFresh();
            if (!triggerCpd) {
                NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            if ([au isEqualToString:@"trustedDeviceSecondaryAuth"]) {
                NSLog(@"[GSAPort] au says trusted device, triggering without /auth");
                pend[@"dsid"] = dsid2fa ?: @"";
                pend[@"idmsToken"] = idmsToken2fa ?: @"";
                NSMutableURLRequest *triggerReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://gsa.apple.com/auth/verify/trusteddevice"]];
                [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:triggerReq];
                [triggerReq setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Content-Type"];
                [triggerReq setValue:triggerCpd[@"User-Agent"] forHTTPHeaderField:@"User-Agent"];
                [triggerReq setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Accept"];
                [triggerReq setValue:@"en-us" forHTTPHeaderField:@"Accept-Language"];
                [triggerReq setValue:identityToken2fa forHTTPHeaderField:@"X-Apple-Identity-Token"];
                [triggerReq setValue:@"com.apple.gs.xcode.auth" forHTTPHeaderField:@"X-Apple-App-Info"];
                [triggerReq setValue:@"11.2 (11B41)" forHTTPHeaderField:@"X-Xcode-Version"];
                [triggerReq setValue:triggerCpd[@"X-MMe-Client-Info"] forHTTPHeaderField:@"X-MMe-Client-Info"];
                if (triggerCpd) { for (NSString *key in triggerCpd) [triggerReq setValue:triggerCpd[key] forHTTPHeaderField:key]; }
                NSURLResponse *triggerResponse = nil;
                NSError *triggerError = nil;
                sendRequestFreshConnection(triggerReq, &triggerResponse, &triggerError);
                pend[@"method"] = @"trusted";
            } else {
                NSLog(@"[GSAPort] requesting /auth to check for verification method");
                NSMutableURLRequest *authCheckReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://gsa.apple.com/auth"]];
                [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:authCheckReq];
                [authCheckReq setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Content-Type"];
                [authCheckReq setValue:triggerCpd[@"User-Agent"] forHTTPHeaderField:@"User-Agent"];
                [authCheckReq setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Accept"];
                [authCheckReq setValue:@"en-us" forHTTPHeaderField:@"Accept-Language"];
                [authCheckReq setValue:identityToken2fa forHTTPHeaderField:@"X-Apple-Identity-Token"];
                [authCheckReq setValue:@"com.apple.gs.xcode.auth" forHTTPHeaderField:@"X-Apple-App-Info"];
                [authCheckReq setValue:@"11.2 (11B41)" forHTTPHeaderField:@"X-Xcode-Version"];
                [authCheckReq setValue:triggerCpd[@"X-MMe-Client-Info"] forHTTPHeaderField:@"X-MMe-Client-Info"];
                if (triggerCpd) { for (NSString *key in triggerCpd) [authCheckReq setValue:triggerCpd[key] forHTTPHeaderField:key]; }
                NSURLResponse *authCheckResponse = nil;
                NSError *authCheckError = nil;
                NSData *authCheckData = sendRequestFreshConnection(authCheckReq, &authCheckResponse, &authCheckError);
                NSHTTPURLResponse *authCheckHttp = (NSHTTPURLResponse *)authCheckResponse;
                NSString *authCookieHeader = authCheckHttp.allHeaderFields[@"Set-Cookie"];
                NSString *aaCookie = nil;
                if (authCookieHeader) {
                    NSRegularExpression *cookieExpr = [NSRegularExpression regularExpressionWithPattern:@"aa=([^;,]+)" options:0 error:nil];
                    NSTextCheckingResult *cookieMatch = [cookieExpr firstMatchInString:authCookieHeader options:0 range:NSMakeRange(0, authCookieHeader.length)];
                    if (cookieMatch) aaCookie = [authCookieHeader substringWithRange:[cookieMatch rangeAtIndex:1]];
                }
                NSString *authCheckBody = authCheckData ? [[NSString alloc] initWithData:authCheckData encoding:NSUTF8StringEncoding] : nil;
                NSString *smsMode = nil, *smsPhoneId = nil, *smsNonFTEU = nil; // i wonder what FTEU stands for? first time EU?
                if (authCheckBody && [authCheckBody rangeOfString:@"Too Many Codes Sent" options:NSCaseInsensitiveSearch].location == NSNotFound && [authCheckBody rangeOfString:@"Verification codes cannot be sent" options:NSCaseInsensitiveSearch].location == NSNotFound) {
                    NSRegularExpression *modeExpr = [NSRegularExpression regularExpressionWithPattern:@"mode=\\\"([^\\\"]+)\\\"" options:0 error:nil];
                    NSTextCheckingResult *modeMatch = [modeExpr firstMatchInString:authCheckBody options:0 range:NSMakeRange(0, authCheckBody.length)];
                    if (modeMatch) smsMode = [authCheckBody substringWithRange:[modeMatch rangeAtIndex:1]];
                    NSRegularExpression *phoneIdExpr = [NSRegularExpression regularExpressionWithPattern:@"phoneNumber\\.id=\\\"([^\\\"]+)\\\"" options:0 error:nil];
                    NSTextCheckingResult *phoneIdMatch = [phoneIdExpr firstMatchInString:authCheckBody options:0 range:NSMakeRange(0, authCheckBody.length)];
                    if (phoneIdMatch) smsPhoneId = [authCheckBody substringWithRange:[phoneIdMatch rangeAtIndex:1]];
                    NSRegularExpression *nonFTEUExpr = [NSRegularExpression regularExpressionWithPattern:@"phoneNumber\\.nonFTEU=\\\"([^\\\"]+)\\\"" options:0 error:nil];
                    NSTextCheckingResult *nonFTEUMatch = [nonFTEUExpr firstMatchInString:authCheckBody options:0 range:NSMakeRange(0, authCheckBody.length)];
                    if (nonFTEUMatch) smsNonFTEU = [authCheckBody substringWithRange:[nonFTEUMatch rangeAtIndex:1]];
                }

                NSDictionary *direct = nil;
                NSDictionary *emailVerification = nil;
                NSDictionary *phoneVerification = nil;
                if (authCheckBody) {
                    NSRegularExpression *bootArgsExpr = [NSRegularExpression regularExpressionWithPattern:@"class=\"boot_args\">(.*?)</script>" options:NSRegularExpressionDotMatchesLineSeparators error:nil];
                    NSTextCheckingResult *bootArgsMatch = [bootArgsExpr firstMatchInString:authCheckBody options:0 range:NSMakeRange(0, authCheckBody.length)];
                    if (bootArgsMatch) {
                        NSString *bootArgsJSON = [authCheckBody substringWithRange:[bootArgsMatch rangeAtIndex:1]];
                        NSDictionary *bootArgs = [NSJSONSerialization JSONObjectWithData:[bootArgsJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
                        direct = bootArgs[@"direct"];
                        emailVerification = direct[@"emailVerification"];
                        phoneVerification = direct[@"phoneNumberVerification"];
                        if (!emailVerification && !phoneVerification && direct) NSLog(@"[GSAPort] unrecognized verification info in boot_args! direct keys: %@", [direct allKeys]);
                    }
                }
                if (!smsPhoneId && phoneVerification[@"trustedPhoneNumber"][@"id"]) {
                    smsPhoneId = [phoneVerification[@"trustedPhoneNumber"][@"id"] description];
                    smsMode = @"sms";
                    id nonFTEUVal = phoneVerification[@"trustedPhoneNumber"][@"nonFTEU"];
                    smsNonFTEU = nonFTEUVal ? [nonFTEUVal description] : @"false";
                }
                if (!smsPhoneId && phoneVerification[@"phoneNumber"][@"id"]) {
                    smsPhoneId = [phoneVerification[@"phoneNumber"][@"id"] description];
                    smsMode = @"sms";
                    id nonFTEUVal = phoneVerification[@"phoneNumber"][@"nonFTEU"];
                    smsNonFTEU = nonFTEUVal ? [nonFTEUVal description] : @"false";
                }
                // the inner part of the phoneNumber dictionary so we parse the string of whatever that is
                if (!smsPhoneId && authCheckBody) {
                    NSRegularExpression *phoneBlockExpr = [NSRegularExpression regularExpressionWithPattern:@"\"trustedPhoneNumber\"\\s*:\\s*\\{([^}]*)\\}" options:0 error:nil];
                    NSTextCheckingResult *phoneBlockMatch = [phoneBlockExpr firstMatchInString:authCheckBody options:0 range:NSMakeRange(0, authCheckBody.length)];
                    if (!phoneBlockMatch) {
                        phoneBlockExpr = [NSRegularExpression regularExpressionWithPattern:@"\"phoneNumber\"\\s*:\\s*\\{([^}]*)\\}" options:0 error:nil];
                        phoneBlockMatch = [phoneBlockExpr firstMatchInString:authCheckBody options:0 range:NSMakeRange(0, authCheckBody.length)];
                    }
                    if (phoneBlockMatch) {
                        NSString *phoneBlock = [authCheckBody substringWithRange:[phoneBlockMatch rangeAtIndex:1]];
                        NSRegularExpression *idExpr2 = [NSRegularExpression regularExpressionWithPattern:@"\"id\"\\s*:\\s*\"?([^\",}]+)\"?" options:0 error:nil];
                        NSTextCheckingResult *idMatch2 = [idExpr2 firstMatchInString:phoneBlock options:0 range:NSMakeRange(0, phoneBlock.length)];
                        if (idMatch2) smsPhoneId = [phoneBlock substringWithRange:[idMatch2 rangeAtIndex:1]];
                        NSRegularExpression *nonFTEUExpr2 = [NSRegularExpression regularExpressionWithPattern:@"\"nonFTEU\"\\s*:\\s*\"?([^\",}]+)\"?" options:0 error:nil];
                        NSTextCheckingResult *nonFTEUMatch2 = [nonFTEUExpr2 firstMatchInString:phoneBlock options:0 range:NSMakeRange(0, phoneBlock.length)];
                        if (nonFTEUMatch2) smsNonFTEU = [phoneBlock substringWithRange:[nonFTEUMatch2 rangeAtIndex:1]];
                        if (smsPhoneId) smsMode = @"sms";
                    }
                }

                pend[@"dsid"] = dsid2fa ?: @"";
                pend[@"idmsToken"] = idmsToken2fa ?: @"";

                if (smsPhoneId && [smsMode isEqualToString:@"sms"]) {
                    NSLog(@"[GSAPort] /auth decided account uses sms verification, sent it");
                    NSMutableURLRequest *smsTriggerReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://gsa.apple.com/auth/verify/phone/put?referrer=/auth"]];
                    [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:smsTriggerReq];
                    smsTriggerReq.HTTPMethod = @"POST";
                    [smsTriggerReq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
                    [smsTriggerReq setValue:@"application/json" forHTTPHeaderField:@"Accept"];
                    [smsTriggerReq setValue:triggerCpd[@"User-Agent"] forHTTPHeaderField:@"User-Agent"];
                    [smsTriggerReq setValue:@"en-us" forHTTPHeaderField:@"Accept-Language"];
                    [smsTriggerReq setValue:identityToken2fa forHTTPHeaderField:@"X-Apple-Identity-Token"];
                    [smsTriggerReq setValue:@"com.apple.gs.xcode.auth" forHTTPHeaderField:@"X-Apple-App-Info"];
                    [smsTriggerReq setValue:@"11.2 (11B41)" forHTTPHeaderField:@"X-Xcode-Version"];
                    [smsTriggerReq setValue:triggerCpd[@"X-MMe-Client-Info"] forHTTPHeaderField:@"X-MMe-Client-Info"];
                    if (aaCookie) [smsTriggerReq setValue:[NSString stringWithFormat:@"aa=%@", aaCookie] forHTTPHeaderField:@"Cookie"];
                    if (triggerCpd) { for (NSString *key in triggerCpd) [smsTriggerReq setValue:triggerCpd[key] forHTTPHeaderField:key]; }
                    smsTriggerReq.HTTPBody = [NSJSONSerialization dataWithJSONObject:@{@"phoneNumber": @{@"id": @([smsPhoneId integerValue])}, @"mode": @"sms"} options:0 error:nil];
                    NSURLResponse *smsTriggerResponse = nil;
                    NSError *smsTriggerError = nil;
                    sendRequestFreshConnection(smsTriggerReq, &smsTriggerResponse, &smsTriggerError);
                    pend[@"method"] = @"sms";
                    pend[@"phoneId"] = smsPhoneId;
                    pend[@"nonFTEU"] = smsNonFTEU ?: @"false";
                    pend[@"smsCookie"] = aaCookie ?: @"";
                } else if (emailVerification[@"id"]) {
                    NSLog(@"[GSAPort] /auth decided account uses email verification, sent");
                    pend[@"method"] = @"email";
                    pend[@"emailId"] = emailVerification[@"id"];
                    pend[@"emailAddrId"] = emailVerification[@"emailAddress"][@"id"] ?: @1;
                    pend[@"emailSecCode"] = emailVerification[@"securityCode"] ?: @{};
                    pend[@"emailCookie"] = aaCookie ?: @"";
                } else {
                    NSLog(@"[GSAPort] /auth wants to use trusted device verification");
                    NSMutableURLRequest *triggerReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://gsa.apple.com/auth/verify/trusteddevice"]];
                    [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:triggerReq];
                    [triggerReq setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Content-Type"];
                    [triggerReq setValue:triggerCpd[@"User-Agent"] forHTTPHeaderField:@"User-Agent"];
                    [triggerReq setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Accept"];
                    [triggerReq setValue:@"en-us" forHTTPHeaderField:@"Accept-Language"];
                    [triggerReq setValue:identityToken2fa forHTTPHeaderField:@"X-Apple-Identity-Token"];
                    [triggerReq setValue:@"com.apple.gs.xcode.auth" forHTTPHeaderField:@"X-Apple-App-Info"];
                    [triggerReq setValue:@"11.2 (11B41)" forHTTPHeaderField:@"X-Xcode-Version"];
                    [triggerReq setValue:triggerCpd[@"X-MMe-Client-Info"] forHTTPHeaderField:@"X-MMe-Client-Info"];
                    if (triggerCpd) { for (NSString *key in triggerCpd) [triggerReq setValue:triggerCpd[key] forHTTPHeaderField:key]; }
                    NSURLResponse *triggerResponse = nil;
                    NSError *triggerError = nil;
                    sendRequestFreshConnection(triggerReq, &triggerResponse, &triggerError);
                    pend[@"method"] = @"trusted";
                }
            }

            pendingTwoFactorState = pend;
            notify_post([pend[@"method"] isEqualToString:@"sms"] ? twoFactorPromptSMS : [pend[@"method"] isEqualToString:@"email"] ? twoFactorPromptEmail : twoFactorPromptTrusted);

            NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        NSString *pet = spd[@"t"][@"com.apple.gs.idms.pet"][@"token"];
        NSLog(@"[GSAPort] got PET from spd");
        NSString *adsid = spd[@"adsid"];
        NSLog(@"[GSAPort] got adsid from spd");

        if (isBrokenAuthenticateURL) {
            NSString *identityFix = base64_encode([[NSString stringWithFormat:@"%@:%@", username, pet] dataUsingEncoding:NSUTF8StringEncoding]);
            NSMutableURLRequest *authReqFix = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:[NSString stringWithFormat:@"https://setup.icloud.com/setup/authenticate/%@", username]]];
            [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:authReqFix];
            [authReqFix setValue:[NSString stringWithFormat:@"Basic %@", identityFix] forHTTPHeaderField:@"Authorization"];

            NSURLResponse *responseFix = nil;
            NSError *errorFix = nil;
            NSData *dataFix = [NSURLConnection sendSynchronousRequest:authReqFix returningResponse:&responseFix error:&errorFix];
            NSHTTPURLResponse *httpResponseFix = (NSHTTPURLResponse *)responseFix;
            if (!httpResponseFix && dataFix) {
                httpResponseFix = [[NSHTTPURLResponse alloc] initWithURL:authReqFix.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            }

            if (!dataFix) {
                NSHTTPURLResponse *failResponseFix = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:502 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponseFix cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            [self.client URLProtocol:self didReceiveResponse:httpResponseFix cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocol:self didLoadData:dataFix];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        if (isBrokenFMIPAuthenticateURL) {
            NSString *identityFixFMIP = base64_encode([[NSString stringWithFormat:@"%@:%@", username, pet] dataUsingEncoding:NSUTF8StringEncoding]);
            NSMutableURLRequest *authReqFixFMIP = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:[NSString stringWithFormat:@"https://setup.icloud.com/setup/fmipauthenticate/%@", username]]];
            [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:authReqFixFMIP];
            [authReqFixFMIP setValue:[NSString stringWithFormat:@"Basic %@", identityFixFMIP] forHTTPHeaderField:@"Authorization"];

            NSURLResponse *responseFixFMIP = nil;
            NSError *errorFixFMIP = nil;
            NSData *dataFixFMIP = [NSURLConnection sendSynchronousRequest:authReqFixFMIP returningResponse:&responseFixFMIP error:&errorFixFMIP];
            NSHTTPURLResponse *httpResponseFixFMIP = (NSHTTPURLResponse *)responseFixFMIP;
            if (!httpResponseFixFMIP && dataFixFMIP) {
                httpResponseFixFMIP = [[NSHTTPURLResponse alloc] initWithURL:authReqFixFMIP.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            }

            if (!dataFixFMIP) {
                NSHTTPURLResponse *failResponseFixFMIP = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:502 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponseFixFMIP cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            [self.client URLProtocol:self didReceiveResponse:httpResponseFixFMIP cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocol:self didLoadData:dataFixFMIP];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        if (isICloudLogin || accountSettingsHasPlaintextCreds) {
            NSString *identity1 = base64_encode([[NSString stringWithFormat:@"%@:%@", username, pet] dataUsingEncoding:NSUTF8StringEncoding]);

            NSMutableURLRequest *authReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:[NSString stringWithFormat:@"https://setup.icloud.com/setup/authenticate/%@", username]]];
            [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:authReq];
            [authReq setValue:[NSString stringWithFormat:@"Basic %@", identity1] forHTTPHeaderField:@"Authorization"];

            NSURLResponse *authResponse = nil;
            NSError *authError = nil;
            NSData *authData = [NSURLConnection sendSynchronousRequest:authReq returningResponse:&authResponse error:&authError];

            NSString *dsid = nil;
            NSString *mmeAuthToken = nil;
            if (authData) {
                NSDictionary *parsed = [NSPropertyListSerialization propertyListWithData:authData options:0 format:NULL error:nil];
                dsid = parsed[@"appleAccountInfo"][@"dsid"];
                mmeAuthToken = parsed[@"tokens"][@"mmeAuthToken"];
            }

            if (!dsid || !mmeAuthToken) {
                NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            NSString *identity2 = base64_encode([[NSString stringWithFormat:@"%@:%@", dsid, mmeAuthToken] dataUsingEncoding:NSUTF8StringEncoding]);

            NSMutableURLRequest *settingsReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://setup.icloud.com/setup/get_account_settings"]];
            [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:settingsReq];
            settingsReq.HTTPMethod = @"POST";
            [settingsReq setValue:[NSString stringWithFormat:@"Basic %@", identity2] forHTTPHeaderField:@"Authorization"];
            [settingsReq setValue:[self.request valueForHTTPHeaderField:@"X-MMe-Client-Info"] forHTTPHeaderField:@"X-MMe-Client-Info"];
            [settingsReq setValue:[self.request valueForHTTPHeaderField:@"User-Agent"] forHTTPHeaderField:@"User-Agent"];
            [settingsReq setValue:@"US" forHTTPHeaderField:@"X-MMe-Country"];
            [settingsReq setValue:@"PDT" forHTTPHeaderField:@"X-MMe-Timezone"];
            [settingsReq setValue:@"false" forHTTPHeaderField:@"X-Aos-Accept-Tos"];
            [settingsReq setValue:@"en-us" forHTTPHeaderField:@"Accept-Language"];
            [settingsReq setValue:@"*/*" forHTTPHeaderField:@"Accept"];

            NSURLResponse *settingsResponse = nil;
            NSError *settingsError = nil;
            NSData *settingsData = [NSURLConnection sendSynchronousRequest:settingsReq returningResponse:&settingsResponse error:&settingsError];
            NSHTTPURLResponse *settingsHttp = (NSHTTPURLResponse *)settingsResponse;

            if (!settingsData) {
                NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:502 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            [self.client URLProtocol:self didReceiveResponse:settingsHttp cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocol:self didLoadData:settingsData];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        if (isLoginDelegates) {
            NSMutableDictionary *substitutedDict = [[NSPropertyListSerialization propertyListWithData:originalBody options:0 format:NULL error:nil] mutableCopy];
            substitutedDict[@"apple-id"] = adsid;
            substitutedDict[@"password"] = pet;
            NSData *substituted = [NSPropertyListSerialization dataWithPropertyList:substitutedDict format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];

            NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://setup.icloud.com/setup/iosbuddy/loginDelegates"]];
            [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:req];
            req.HTTPMethod = @"POST";
            req.HTTPBody = substituted;
            [req setValue:@"text/x-xml-plist" forHTTPHeaderField:@"Content-Type"];
            [req setValue:[self.request valueForHTTPHeaderField:@"X-MMe-Client-Info"] forHTTPHeaderField:@"X-MMe-Client-Info"];
            [req setValue:[self.request valueForHTTPHeaderField:@"User-Agent"] forHTTPHeaderField:@"User-Agent"];
            [req setValue:@"US" forHTTPHeaderField:@"X-MMe-Country"];
            [req setValue:@"PDT" forHTTPHeaderField:@"X-MMe-Timezone"];
            [req setValue:@"en-us" forHTTPHeaderField:@"Accept-Language"];
            [req setValue:@"*/*" forHTTPHeaderField:@"Accept"];

            NSURLResponse *response = nil;
            NSError *error = nil;
            NSData *data = [NSURLConnection sendSynchronousRequest:req returningResponse:&response error:&error];
            NSHTTPURLResponse *httpResponse = (NSHTTPURLResponse *)response;
            if (!httpResponse && data) {
                httpResponse = [[NSHTTPURLResponse alloc] initWithURL:req.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            }

            if (!data) {
                NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:502 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            NSMutableDictionary *delegatesRespDict = [[NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil] mutableCopy];
            NSDictionary *delegatesDict = delegatesRespDict[@"delegates"];
            NSDictionary *mobilemeDict = [delegatesDict isKindOfClass:[NSDictionary class]] ? delegatesDict[@"com.apple.mobileme"] : nil;
            BOOL mobilemeHasTokens = [mobilemeDict isKindOfClass:[NSDictionary class]] && [mobilemeDict[@"tokens"] isKindOfClass:[NSDictionary class]];

            if (mobilemeHasTokens) {
                NSString *identityAuthLD = base64_encode([[NSString stringWithFormat:@"%@:%@", username, pet] dataUsingEncoding:NSUTF8StringEncoding]);
                NSMutableURLRequest *authReqLD = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:[NSString stringWithFormat:@"https://setup.icloud.com/setup/authenticate/%@", username]]];
                [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:authReqLD];
                [authReqLD setValue:[NSString stringWithFormat:@"Basic %@", identityAuthLD] forHTTPHeaderField:@"Authorization"];

                NSURLResponse *authResponseLD = nil;
                NSError *authErrorLD = nil;
                NSData *authDataLD = [NSURLConnection sendSynchronousRequest:authReqLD returningResponse:&authResponseLD error:&authErrorLD];

                NSString *oldDsid = nil;
                NSString *oldStyleToken = nil;
                if (authDataLD) {
                    NSDictionary *parsedAuthLD = [NSPropertyListSerialization propertyListWithData:authDataLD options:0 format:NULL error:nil];
                    oldDsid = parsedAuthLD[@"appleAccountInfo"][@"dsid"];
                    oldStyleToken = parsedAuthLD[@"tokens"][@"mmeAuthToken"];
                }

                if (oldDsid && oldStyleToken) {
                    NSString *identitySettingsLD = base64_encode([[NSString stringWithFormat:@"%@:%@", oldDsid, oldStyleToken] dataUsingEncoding:NSUTF8StringEncoding]);
                    NSMutableURLRequest *settingsReqLD = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://setup.icloud.com/setup/get_account_settings"]];
                    [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:settingsReqLD];
                    settingsReqLD.HTTPMethod = @"POST";
                    [settingsReqLD setValue:[NSString stringWithFormat:@"Basic %@", identitySettingsLD] forHTTPHeaderField:@"Authorization"];
                    [settingsReqLD setValue:[self.request valueForHTTPHeaderField:@"X-MMe-Client-Info"] forHTTPHeaderField:@"X-MMe-Client-Info"];
                    [settingsReqLD setValue:[self.request valueForHTTPHeaderField:@"User-Agent"] forHTTPHeaderField:@"User-Agent"];
                    [settingsReqLD setValue:@"US" forHTTPHeaderField:@"X-MMe-Country"];
                    [settingsReqLD setValue:@"PDT" forHTTPHeaderField:@"X-MMe-Timezone"];
                    [settingsReqLD setValue:@"false" forHTTPHeaderField:@"X-Aos-Accept-Tos"];
                    [settingsReqLD setValue:@"en-us" forHTTPHeaderField:@"Accept-Language"];
                    [settingsReqLD setValue:@"*/*" forHTTPHeaderField:@"Accept"];

                    NSURLResponse *settingsResponseLD = nil;
                    NSError *settingsErrorLD = nil;
                    NSData *settingsDataLD = [NSURLConnection sendSynchronousRequest:settingsReqLD returningResponse:&settingsResponseLD error:&settingsErrorLD];

                    NSDictionary *replacementTokens = nil;
                    if (settingsDataLD) {
                        NSDictionary *parsedSettingsLD = [NSPropertyListSerialization propertyListWithData:settingsDataLD options:0 format:NULL error:nil];
                        if ([parsedSettingsLD[@"tokens"] isKindOfClass:[NSDictionary class]]) {
                            replacementTokens = parsedSettingsLD[@"tokens"];
                        }
                    }

                    if (replacementTokens) {
                        NSMutableDictionary *mutableDelegates = [delegatesDict mutableCopy];
                        NSMutableDictionary *mutableMobileme = [mobilemeDict mutableCopy];
                        mutableMobileme[@"tokens"] = replacementTokens;
                        mutableDelegates[@"com.apple.mobileme"] = mutableMobileme;
                        delegatesRespDict[@"delegates"] = mutableDelegates;
                        NSData *modifiedDelegatesData = [NSPropertyListSerialization dataWithPropertyList:delegatesRespDict format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
                        if (modifiedDelegatesData) data = modifiedDelegatesData;
                    }
                }
            }

            [self.client URLProtocol:self didReceiveResponse:httpResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocol:self didLoadData:data];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        if (isIMFT) {
            NSString *delegatesXML = [NSString stringWithFormat:@"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n\t<dict>\n\t\t<key>apple-id</key>\n\t\t<string>%@</string>\n\t\t<key>client-id</key>\n\t\t<string/>\n\t\t<key>delegates</key>\n\t\t<dict>\n\t\t\t<key>com.apple.madrid</key>\n\t\t\t<dict/>\n\t\t</dict>\n\t\t<key>password</key>\n\t\t<string>%@</string>\n\t</dict>\n</plist>", adsid, pet];
            NSData *delegatesData = [delegatesXML dataUsingEncoding:NSUTF8StringEncoding];

            NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://setup.icloud.com/setup/iosbuddy/loginDelegates"]];
            [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:req];
            req.HTTPMethod = @"POST";
            req.HTTPBody = delegatesData;
            [req setValue:@"text/plist" forHTTPHeaderField:@"Content-Type"];
            [req setValue:@"<iPhone4,1> <iPhone OS;6.1.3;10B329> <com.apple.AppleAccount/1.0 (com.apple.Accounts/113)>" forHTTPHeaderField:@"X-MMe-Client-Info"];
            [req setValue:@"Accounts/113 CFNetwork/609.1.4 Darwin/13.0.0" forHTTPHeaderField:@"User-Agent"];
            for (NSString *key in self.request.allHTTPHeaderFields) {
                NSString *lower = [key lowercaseString];
                if (![lower isEqualToString:@"host"] && ![lower isEqualToString:@"content-length"] && ![lower isEqualToString:@"content-encoding"] && ![lower isEqualToString:@"x-mme-client-info"] && ![lower isEqualToString:@"content-type"] && ![lower isEqualToString:@"user-agent"]) {
                    [req setValue:[self.request valueForHTTPHeaderField:key] forHTTPHeaderField:key];
                }
            }

            NSURLResponse *response = nil;
            NSError *error = nil;

            NSLog(@"[GSAPort] making loginDelegates request for IM/FT");
            NSData *data = [NSURLConnection sendSynchronousRequest:req returningResponse:&response error:&error];
            NSHTTPURLResponse *httpResponse = (NSHTTPURLResponse *)response;
            if (!httpResponse && data) {
                httpResponse = [[NSHTTPURLResponse alloc] initWithURL:req.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            }

            if (!data) {
                NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:502 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            NSDictionary *parsed = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
            NSDictionary *serviceData = parsed[@"delegates"][@"com.apple.madrid"][@"service-data"];
            NSString *authToken = serviceData[@"auth-token"];
            NSString *profileId = serviceData[@"profile-id"];
            NSDictionary *selfHandle = serviceData[@"self-handle"];

            if (!authToken) {
                NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            NSMutableDictionary *responseDict = [NSMutableDictionary dictionary];
            responseDict[@"status"] = @0;
            responseDict[@"auth-token"] = authToken;
            if (profileId) responseDict[@"profile-id"] = profileId;
            if (selfHandle) responseDict[@"self-handle"] = selfHandle;
            NSData *responseData = [NSPropertyListSerialization dataWithPropertyList:responseDict format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];

            NSHTTPURLResponse *okResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{@"Content-Type": @"application/xml"}];
            [self.client URLProtocol:self didReceiveResponse:okResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocol:self didLoadData:responseData];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        if (isGC) {
            NSMutableDictionary *substitutedDict = [[NSPropertyListSerialization propertyListWithData:originalBody options:0 format:NULL error:nil] mutableCopy];
            substitutedDict[@"username"] = adsid;
            substitutedDict[@"password"] = pet;
            NSData *substituted = [NSPropertyListSerialization dataWithPropertyList:substitutedDict format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];

            NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"https://profile.gc.apple.com/WebObjects/GKProfileService.woa/wa/authenticateUser"]];
            [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:req];
            req.HTTPMethod = @"POST";
            req.HTTPBody = substituted;

            for (NSString *key in self.request.allHTTPHeaderFields) {
                NSString *lower = [key lowercaseString];
                if (![lower isEqualToString:@"host"] && ![lower isEqualToString:@"content-length"] && ![lower isEqualToString:@"content-encoding"]) {
                    [req setValue:[self.request valueForHTTPHeaderField:key] forHTTPHeaderField:key];
                }
            }
            if (![req valueForHTTPHeaderField:@"Content-Type"]) {
                [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
            }

            NSLog(@"making modified GC request");
            NSURLResponse *response = nil;
            NSError *error = nil;
            NSData *data = [NSURLConnection sendSynchronousRequest:req returningResponse:&response error:&error];
            NSHTTPURLResponse *httpResponse = (NSHTTPURLResponse *)response;
            if (!httpResponse && data) {
                httpResponse = [[NSHTTPURLResponse alloc] initWithURL:req.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            }

            if (!data) {
                NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:502 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            NSMutableDictionary *outHeaders = [NSMutableDictionary dictionary];
            if ([httpResponse.allHeaderFields objectForKey:@"Content-Type"]) [outHeaders setObject:[httpResponse.allHeaderFields objectForKey:@"Content-Type"] forKey:@"Content-Type"];
            if ([httpResponse.allHeaderFields objectForKey:@"Content-Encoding"]) [outHeaders setObject:[httpResponse.allHeaderFields objectForKey:@"Content-Encoding"] forKey:@"Content-Encoding"];

            NSHTTPURLResponse *okResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:httpResponse.statusCode HTTPVersion:@"HTTP/1.1" headerFields:outHeaders];
            [self.client URLProtocol:self didReceiveResponse:okResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocol:self didLoadData:data];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        if (isFMIPInit) {
            NSMutableDictionary *bodyDict = [[NSJSONSerialization JSONObjectWithData:originalBody options:0 error:nil] mutableCopy];
            NSMutableDictionary *clientContext = [bodyDict[@"clientContext"] mutableCopy];
            clientContext[@"osVersion"] = @"9.0";
            clientContext[@"appVersion"] = @"5.0";
            bodyDict[@"clientContext"] = clientContext;
            NSData *rewrittenBody = [NSJSONSerialization dataWithJSONObject:bodyDict options:0 error:nil];

            NSString *identityFMIP = base64_encode([[NSString stringWithFormat:@"%@:%@", adsid, pet] dataUsingEncoding:NSUTF8StringEncoding]);

            NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:request.URL];
            [NSURLProtocol setProperty:@YES forKey:@"GSAPortHandled" inRequest:req];
            req.HTTPMethod = request.HTTPMethod;
            req.HTTPBody = rewrittenBody;
            for (NSString *key in request.allHTTPHeaderFields) {
                [req setValue:[request valueForHTTPHeaderField:key] forHTTPHeaderField:key];
            }
            [req setValue:[NSString stringWithFormat:@"Basic %@", identityFMIP] forHTTPHeaderField:@"Authorization"];
            if ([request valueForHTTPHeaderField:@"X-Apple-Find-API-Ver"]) {
                [req setValue:@"3.0" forHTTPHeaderField:@"X-Apple-Find-API-Ver"];
            }

            NSURLResponse *response = nil;
            NSError *error = nil;
            NSData *data = [NSURLConnection sendSynchronousRequest:req returningResponse:&response error:&error];
            NSHTTPURLResponse *httpResponse = (NSHTTPURLResponse *)response;
            if (!httpResponse && data) {
                httpResponse = [[NSHTTPURLResponse alloc] initWithURL:request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
            }

            if (!data) {
                NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:502 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
                [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                [self.client URLProtocolDidFinishLoading:self];
                return;
            }

            [self.client URLProtocol:self didReceiveResponse:httpResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            [self.client URLProtocol:self didLoadData:data];
            [self.client URLProtocolDidFinishLoading:self];
            return;
        }

        NSHTTPURLResponse *failResponse = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:401 HTTPVersion:@"HTTP/1.1" headerFields:@{}];
        [self.client URLProtocol:self didReceiveResponse:failResponse cacheStoragePolicy:NSURLCacheStorageNotAllowed];
        [self.client URLProtocolDidFinishLoading:self];
    }];
    return;
}

@end

%group GSAPortSession
%hook NSURLSession

+ (NSURLSession *)sessionWithConfiguration:(NSURLSessionConfiguration *)config {
    config.protocolClasses = [@[[GSAPortProtocol class]] arrayByAddingObjectsFromArray:config.protocolClasses ?: @[]];
    return %orig;
}

+ (NSURLSession *)sessionWithConfiguration:(NSURLSessionConfiguration *)config delegate:(id)delegate delegateQueue:(NSOperationQueue *)queue {
    config.protocolClasses = [@[[GSAPortProtocol class]] arrayByAddingObjectsFromArray:config.protocolClasses ?: @[]];
    return %orig;
}

%end
%end

%ctor {
    NSString *processName = [[NSProcessInfo processInfo] processName];
    NSLog(@"[GSAPort] ctor, loaded into process: %@", processName);
    [NSURLProtocol registerClass:[GSAPortProtocol class]];
    if (kCFCoreFoundationVersionNumber > 847.27) %init(GSAPortSession);
    notify_register_dispatch(twoFactorCodeNotification, &persistentCodeToken, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^(int token) {
        uint64_t state = 0;
        notify_get_state(token, &state);
        if (state > 0) handleTwoFactorCodeSubmission([NSString stringWithFormat:@"%06llu", state]);
    });
    notify_register_dispatch(twoFactorCancelNotification, &persistentCancelToken, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^(int token) {
        pendingTwoFactorState = nil;
    });
    notify_register_dispatch(twoFactorVerifyingCancelNotification, &persistentVerifyCancelToken, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^(int token) {
        twoFactorVerificationCancelled = YES;
    });
    notify_register_check(anisetteErrorNotification, &anisetteErrorToken);
    if ([processName isEqualToString:@"SpringBoard"]) {
        notify_register_check(twoFactorCodeNotification, &twoFactorCodeNotificationToken);
        static int smsToken = 0, emailToken = 0, trustedToken = 0, dismissToken = 0, incorrectCodeToken = 0, verifiedToken = 0;
        notify_register_dispatch(twoFactorPromptSMS, &smsToken, dispatch_get_main_queue(), ^(int token) {
            showVerificationCodePrompt(@"Check your SMS for a verification code and enter it here:");
        });
        notify_register_dispatch(twoFactorPromptEmail, &emailToken, dispatch_get_main_queue(), ^(int token) {
            showVerificationCodePrompt(@"Check your email for a verification code and enter it here:");            
        });
        notify_register_dispatch(twoFactorPromptTrusted, &trustedToken, dispatch_get_main_queue(), ^(int token) {
            showVerificationCodePrompt(@"Check your other Apple devices for a verification code and enter it here:");
        });
        notify_register_dispatch(twoFactorPromptDismissNotification, &dismissToken, dispatch_get_main_queue(), ^(int token) {
            if (activeTwoFactorAlert) {
                [activeTwoFactorAlert dismissWithClickedButtonIndex:activeTwoFactorAlert.cancelButtonIndex animated:YES];
                activeTwoFactorAlert = nil;
                activeTwoFactorPrompt = nil;
            }
        });
        notify_register_dispatch(twoFactorIncorrectCodeNotification, &incorrectCodeToken, dispatch_get_main_queue(), ^(int token) {
            if (activeVerifyingAlert) {
                verifyingAlertSuppressCancelNotify = YES;
                [activeVerifyingAlert dismissWithClickedButtonIndex:activeVerifyingAlert.cancelButtonIndex animated:YES];
                activeVerifyingAlert = nil;
                activeVerifyingDelegate = nil;
            }
            GSAPortIncorrectCodeAlertDelegate *delegate = [GSAPortIncorrectCodeAlertDelegate new];
            activeIncorrectCodeDelegate = delegate;
            [[[UIAlertView alloc] initWithTitle:@"Incorrect verification code" message:nil delegate:delegate cancelButtonTitle:@"OK" otherButtonTitles:nil] show];
        });
        notify_register_dispatch(twoFactorVerifiedNotification, &verifiedToken, dispatch_get_main_queue(), ^(int token) {
            if (activeVerifyingAlert) {
                verifyingAlertSuppressCancelNotify = YES;
                [activeVerifyingAlert dismissWithClickedButtonIndex:activeVerifyingAlert.cancelButtonIndex animated:YES];
                activeVerifyingAlert = nil;
                activeVerifyingDelegate = nil;
            }
            [[[UIAlertView alloc] initWithTitle:@"Code validated!" message:nil delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil] show];
        });
        notify_register_dispatch(anisetteErrorNotification, &anisetteErrorToken, dispatch_get_main_queue(), ^(int token) {
            uint64_t state = 0;
            notify_get_state(token, &state);
            NSString *message = anisetteErrorStringForCode((NSInteger)state);
            if (message.length > 0) [[[UIAlertView alloc] initWithTitle:@"GSAPort Error" message:message delegate:nil cancelButtonTitle:@"OK" otherButtonTitles:nil] show];
        });
    }
}