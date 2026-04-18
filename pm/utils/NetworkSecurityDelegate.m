//  NetworkSecurityApp
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import "NetworkSecurityDelegate.h"


@implementation NetworkSecurityDelegate
@synthesize choice;

- (void)alertEnded:(NSAlert *)alert code:(int)aChoice context:(void *) v {
    self.choice = aChoice;
}

@end
