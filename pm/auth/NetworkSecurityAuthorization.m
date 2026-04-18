//  NetworkSecurityAuthorization.m
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import "pm/auth/NetworkSecurityAuthorization.h"
#import "pm/NetworkSecurityConstants.h"
#import "pm/utils/NetworkSecurityFileWriter.h"

@implementation NetworkSecurityAuthorization

- (void) conditionallyInstallAuthorizationRule {
    AuthorizationRef hostsAuthorizationRef = [[authorizationView authorization] authorizationRef];
    OSStatus updateRightsStatus;
    CFDictionaryRef registeredRights = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    
    /// Store rights dictionary in registeredRights.
    AuthorizationRightGet(NSAuthorizedFile, &registeredRights);
    
    NSString * rule = [(NSDictionary *)registeredRights valueForKey:@"comment"];
    if ([rule isEqualToString:@NSAuthenticationRuleComment]) {
        NSLog(@"Authentication passed");
    } else {
        [NetworkSecurityFileWriter backupHostsFileWithExtension:@"orig"];
        NSArray *keys = [NSArray arrayWithObjects:@"class", @"comment", @"group", @"shared", @"timeout" , nil];
        NSArray *values = [NSArray arrayWithObjects:@"user", @NSAuthenticationRuleComment, @"admin", [NSNumber numberWithBool:YES], [NSNumber numberWithInt:300], nil];
        NSDictionary *rightDefinition = [NSDictionary dictionaryWithObjects:values forKeys:keys];
        updateRightsStatus = AuthorizationRightSet(hostsAuthorizationRef, NSAuthorizedFile,
                                                   (CFDictionaryRef)rightDefinition,
                                                   NULL, NULL, NULL);
        if (updateRightsStatus == errAuthorizationSuccess) {
            NSLog(@"Update Rights Status");
        } else {
            // TODO: raise error.
        }
    }
    CFRelease(registeredRights);
}

- (id) initWithauthorizationView:(SFAuthorizationView *) anauthorizationView {
    self = [super init];

    if (self) {
        authorizationView = anauthorizationView;
        
        AuthorizationItem hostsAuthorizationItems[2];
        hostsAuthorizationItems[0].name = NSAuthenticationRule;
        hostsAuthorizationItems[0].valueLength = 0;
        hostsAuthorizationItems[0].value = NULL;
        hostsAuthorizationItems[0].flags = 0;
        hostsAuthorizationItems[1].name = NSAuthorizedFile;
        hostsAuthorizationItems[1].valueLength = 0;
        hostsAuthorizationItems[1].value = NULL;
        hostsAuthorizationItems[1].flags = 0;

        hostFileRights.count = 2;
        hostFileRights.items = hostsAuthorizationItems;

        [authorizationView setAuthorizationRights:&hostFileRights];
        [authorizationView updateStatus:self];
        [authorizationView setAutoupdate:YES];
    }
    return self;
}

- (void) obtain {
    [authorizationView authorize:self];
}


@end
