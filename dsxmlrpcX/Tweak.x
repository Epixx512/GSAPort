#import <Foundation/Foundation.h>
#import <substrate.h>

@interface dsxmlrpcXProtocol : NSURLProtocol
@end

@implementation dsxmlrpcXProtocol

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
	if ([NSURLProtocol propertyForKey:@"dsxmlrpcXHandled" inRequest:request]) return NO;
	if ([request.URL.host isEqualToString:@"identity.apple.com"] && [request.URL.path isEqualToString:@"/dsservices/dsxmlrpc"]) return YES;
	return NO;
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
	return request;
}

- (void)startLoading {
	NSOperationQueue *queue = [[NSOperationQueue alloc] init];
	[queue addOperationWithBlock:^{
		NSMutableURLRequest *newReq = [self.request mutableCopy];
		if ([self.request.URL.host isEqualToString:@"identity.apple.com"] && [self.request.URL.path isEqualToString:@"/dsservices/dsxmlrpc"]) {
			NSData *bodyData = newReq.HTTPBody;
			if (bodyData) {
				NSString *body = [[NSString alloc] initWithData:bodyData encoding:NSUTF8StringEncoding];
				// doing this cause it's xmlrpc not an xml plist and foundation doesn't have a good parser for this and i'm too lazy to import an external library so this will do
				if ([body rangeOfString:@"<string>iPhone OS</string>"].location != NSNotFound) {
					NSString *newBody = [body stringByReplacingOccurrencesOfString:@"<string>iPhone OS</string>" withString:@"<string>iOS</string>"];
					newReq.HTTPBody = [newBody dataUsingEncoding:NSUTF8StringEncoding];
				}
			}
		}
		[NSURLProtocol setProperty:@YES forKey:@"dsxmlrpcXHandled" inRequest:newReq];
		NSURLResponse *response = nil;
		NSError *error = nil;
		NSData *data = [NSURLConnection sendSynchronousRequest:newReq returningResponse:&response error:&error];
		if (error) {
			[self.client URLProtocol:self didFailWithError:error];
			return;
		}
		[self.client URLProtocol:self didReceiveResponse:response cacheStoragePolicy:NSURLCacheStorageNotAllowed];
		[self.client URLProtocol:self didLoadData:data];
		[self.client URLProtocolDidFinishLoading:self];
	}];
}

- (void)stopLoading {
}

@end

%ctor {
	[NSURLProtocol registerClass:[dsxmlrpcXProtocol class]];
}