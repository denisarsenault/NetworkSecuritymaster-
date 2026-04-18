//  NetworkSecurityAuthorization.h
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>
#import <SecurityInterface/SFAuthorizationView.h>

@interface NetworkSecurityAuthorization : NSObject {
@private
    SFAuthorizationView * authorizationView;
    AuthorizationRights hostFileRights;
}

- (id) initWithauthorizationView:(SFAuthorizationView *) anauthorizationView;
- (void) obtain;
- (void) conditionallyInstallAuthorizationRule;
@end
