//  NetworkSecurityAppController.h
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>
#import <SecurityInterface/SFAuthorizationView.h>

#import "pm/models/NetworkSecurityFileModel.h"
#import "pm/auth/NetworkSecurityAuthorization.h"

@interface NetworkSecurityAppController : NSObject {
//@private
    IBOutlet SFAuthorizationView *authorizationView;
    NetworkSecurityFileModel *hostfile;
    NetworkSecurityAuthorization *authorization;
}

- (BOOL) isAuthenticated;
- (void) setUp:(NSUndoManager *)undoManager;

//@property (assign) IBOutlet NSHostListController *controller;
@property (assign) IBOutlet NetworkSecurityFileModel *hostfile;

@end
