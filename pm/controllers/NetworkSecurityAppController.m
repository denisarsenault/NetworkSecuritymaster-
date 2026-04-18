//  NetworkSecurityAppcontroller.m
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import "pm/controllers/NetworkSecurityAppController.h"
#import "pm/NetworkSecurityConstants.h"

@implementation NetworkSecurityAppController

@synthesize hostfile;

- (void) setUp:(NSUndoManager *)undoManager {
    NSLog(@"setUp");
    hostfile.undoManager = undoManager;
    NSLog(@"setUp undomanager is %@", hostfile.undoManager);
    
    /// initialize authorization settings
    authorization = [[NetworkSecurityAuthorization alloc] initWithauthorizationView:authorizationView];
    hostfile.authorization = authorization;
    authorizationView.delegate = self;
    
    /// We do not really change the value here, but we inform that it has changed
    /// (actual value is from SFAuthorizationViewUnlockedState)
    [self willChangeValueForKey:@"authenticated"];
    [self didChangeValueForKey:@"authenticated"];
}

#pragma mark authorization delegates

- (void)authorizationViewDidAuthorize:(SFAuthorizationView *)view {
    [authorization conditionallyInstallAuthorizationRule];

    /// see above
    [self willChangeValueForKey:@"authenticated"];
    [self didChangeValueForKey:@"authenticated"];
}

- (void)authorizationViewDidDeauthorize:(SFAuthorizationView *)view {
    
    /// see above
    [self willChangeValueForKey:@"authenticated"];
    [self didChangeValueForKey:@"authenticated"];
}

- (BOOL)isAuthenticated{
    return [authorizationView authorizationState] == SFAuthorizationViewUnlockedState;
}

@end
