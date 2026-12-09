#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

static NSString *const PageURL = @"ptlc-check://fixture/index.html";

@interface WebCheck : NSObject <WKURLSchemeHandler, WKNavigationDelegate, WKScriptMessageHandler>
@property (nonatomic) NSDictionary<NSString *, NSData *> *assets;
@property (nonatomic) NSMutableSet<NSString *> *served;
@property (nonatomic) NSDictionary *result;
@end

@implementation WebCheck

- (void)webView:(WKWebView *)view startURLSchemeTask:(id<WKURLSchemeTask>)task {
    NSURL *url = task.request.URL;
    NSString *path = url.path ?: @"";
    NSData *data = self.assets[path];
    if (![url.scheme isEqualToString:@"ptlc-check"] ||
        ![url.host isEqualToString:@"fixture"] || url.query || !data ||
        ![task.request.HTTPMethod isEqualToString:@"GET"]) {
        [task didFailWithError:[NSError errorWithDomain:NSURLErrorDomain
            code:NSURLErrorResourceUnavailable userInfo:nil]];
        return;
    }
    NSDictionary *types = @{@"html": @"text/html; charset=utf-8", @"json": @"application/json",
        @"wasm": @"application/wasm", @"mjs": @"text/javascript", @"js": @"text/javascript"};
    NSDictionary *headers = @{@"Content-Type": types[path.pathExtension],
        @"Content-Length": @(data.length).stringValue, @"Access-Control-Allow-Origin": @"*"};
    NSHTTPURLResponse *response = [[NSHTTPURLResponse alloc] initWithURL:url statusCode:200
        HTTPVersion:@"HTTP/1.1" headerFields:headers];
    [self.served addObject:path];
    [task didReceiveResponse:response];
    [task didReceiveData:data];
    [task didFinish];
}

- (void)webView:(WKWebView *)view stopURLSchemeTask:(id<WKURLSchemeTask>)task {}

- (void)webView:(WKWebView *)view decidePolicyForNavigationAction:(WKNavigationAction *)action
        decisionHandler:(void (^)(WKNavigationActionPolicy))complete {
    complete([action.request.URL.absoluteString isEqualToString:PageURL]
        ? WKNavigationActionPolicyAllow : WKNavigationActionPolicyCancel);
}

- (void)webView:(WKWebView *)view didFailProvisionalNavigation:(WKNavigation *)nav withError:(NSError *)err {
    self.result = @{@"status": @"FAIL", @"stage": @"navigation", @"code": @(err.code)};
}

- (void)webViewWebContentProcessDidTerminate:(WKWebView *)view {
    self.result = @{@"status": @"FAIL", @"stage": @"web-content-terminated"};
}

- (void)userContentController:(WKUserContentController *)controller didReceiveScriptMessage:(WKScriptMessage *)message {
    if (!message.frameInfo.isMainFrame || self.result ||
        ![message.name isEqualToString:@"result"]) return;
    NSDictionary *body = [message.body isKindOfClass:NSDictionary.class] ? message.body : @{};
    id sharedBufferRefusals = body[@"shared_buffer_refusals"];
    id sharedWitnessRefusals = body[@"shared_witness_refusals"];
    if ([body[@"status"] isEqual:@"PASS"] && [body[@"core_v1_rows"] isEqual:@6] &&
        [body[@"musig2_aggregate_pairs"] isEqual:@2] && [body[@"refusal_checks"] isEqual:@20] &&
        [body[@"completion_rows"] isEqual:@8] && [body[@"completion_refusals"] isEqual:@20] &&
        [body[@"offset_view_acceptances"] isEqual:@3] && [body[@"number_array_acceptances"] isEqual:@3] &&
        [body[@"fixed_length_refusals"] isEqual:@26] && [body[@"spec_v1_refusals"] isEqual:@14] &&
        [body[@"byte_value_refusals"] isEqual:@33] &&
        [body[@"nom_original_rows"] isEqual:@12] && [body[@"nom_original_refusals"] isEqual:@56] &&
        [body[@"pre_signatures"] isEqual:@6] && [body[@"pre_signatures_with_key"] isEqual:@6] &&
        [body[@"pre_sign_with_key_refusals"] isEqual:@1] && [body[@"signing_context_refusals"] isEqual:@3] &&
        [body[@"signing_scalar_and_view_refusals"] isEqual:@3] &&
        [body[@"completed_signatures"] isEqual:@6] && [body[@"extracted_witnesses"] isEqual:@6] &&
        [body[@"witness_completion_refusals"] isEqual:@6] && [body[@"witness_extraction_refusals"] isEqual:@5] &&
        ([sharedBufferRefusals isEqual:@0] || [sharedBufferRefusals isEqual:@1]) &&
        ([sharedWitnessRefusals isEqual:@0] || [sharedWitnessRefusals isEqual:@1])) {
        self.result = @{@"status": @"PASS", @"core_v1_rows": @6,
            @"musig2_aggregate_pairs": @2, @"refusal_checks": @20,
            @"completion_rows": @8, @"completion_refusals": @20,
            @"offset_view_acceptances": @3, @"number_array_acceptances": @3, @"fixed_length_refusals": @26,
            @"spec_v1_refusals": @14,
            @"byte_value_refusals": @33,
            @"nom_original_rows": @12, @"nom_original_refusals": @56,
            @"pre_signatures": @6, @"pre_signatures_with_key": @6, @"pre_sign_with_key_refusals": @1,
            @"signing_context_refusals": @3, @"signing_scalar_and_view_refusals": @3,
            @"shared_buffer_refusals": sharedBufferRefusals,
            @"completed_signatures": @6, @"extracted_witnesses": @6,
            @"witness_completion_refusals": @6, @"witness_extraction_refusals": @5,
            @"shared_witness_refusals": sharedWitnessRefusals};
        return;
    }
    NSArray *stages = @[@"load-module", @"load-fixtures", @"instantiate", @"verify-vectors", @"sign-vectors",
        @"witness-vectors"];
    NSArray *errors = @[@"CompileError", @"LinkError", @"RuntimeError", @"SyntaxError", @"TypeError"];
    self.result = @{@"status": @"FAIL",
        @"stage": [stages containsObject:body[@"stage"] ?: @""] ? body[@"stage"] : @"unexpected-message",
        @"error": [errors containsObject:body[@"error"] ?: @""] ? body[@"error"] : @"check"};
}

@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc != 3) return 2;
        NSString *tests = @(argv[1]);
        NSString *package = @(argv[2]);
        NSMutableDictionary<NSString *, NSData *> *assets = [NSMutableDictionary new];
        for (NSString *name in @[@"index.html", @"webkit.mjs", @"cases.mjs", @"v1.json",
                @"musig2_public_v1.json", @"nom_send_v1.json", @"nom_original_v1.json",
                @"ptlc_crypto_core.js", @"ptlc_crypto_core_bg.wasm"]) {
            NSString *directory = [name hasPrefix:@"ptlc_crypto_core"] ? package : tests;
            NSData *data = [NSData dataWithContentsOfFile:[directory stringByAppendingPathComponent:name]
                options:NSDataReadingMappedIfSafe error:nil];
            if (data.length == 0 || data.length > 8U * 1024U * 1024U) return 2;
            assets[[@"/" stringByAppendingString:name]] = data;
        }

        [NSApplication.sharedApplication setActivationPolicy:NSApplicationActivationPolicyProhibited];
        WebCheck *check = [WebCheck new];
        check.assets = assets;
        check.served = [NSMutableSet new];
        WKWebViewConfiguration *config = [WKWebViewConfiguration new];
        config.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
        [config setURLSchemeHandler:check forURLScheme:@"ptlc-check"];
        [config.userContentController addScriptMessageHandler:check name:@"result"];
        WKWebView *view = [[WKWebView alloc] initWithFrame:CGRectMake(0, 0, 480, 160) configuration:config];
        view.navigationDelegate = check;
        [view loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:PageURL]]];
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:25];
        while (!check.result && deadline.timeIntervalSinceNow > 0) {
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.025]];
        }

        NSMutableDictionary *report = check.result ? [check.result mutableCopy] :
            [@{@"status": @"FAIL", @"stage": @"timeout"} mutableCopy];
        if ([report[@"status"] isEqual:@"PASS"] && check.served.count != assets.count) {
            report[@"status"] = @"FAIL";
            report[@"stage"] = @"resource-coverage";
        }
        report[@"engine"] = @"WKWebView";
        report[@"webkit_framework_version"] =
            [[NSBundle bundleForClass:WKWebView.class] objectForInfoDictionaryKey:@"CFBundleVersion"] ?: @"unknown";
        report[@"persistent_website_data"] = @(config.websiteDataStore.isPersistent);
        report[@"served_resources"] = [check.served.allObjects sortedArrayUsingSelector:@selector(compare:)];
        NSData *json = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingSortedKeys error:nil];
        if (!json) return 2;
        [NSFileHandle.fileHandleWithStandardOutput writeData:json];
        [NSFileHandle.fileHandleWithStandardOutput writeData:[@"\n" dataUsingEncoding:NSUTF8StringEncoding]];
        [view stopLoading];
        [config.userContentController removeScriptMessageHandlerForName:@"result"];
        return [report[@"status"] isEqual:@"PASS"] ? 0 : 1;
    }
}
