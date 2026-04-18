//  NetworkSecurityApp
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>
#import "HostsPrefpane.h"


@implementation HostsPrefpane

@synthesize appController, window;

- (void)mainViewDidLoad
{    
    [appController setUp:nil];
}

- (void)didUnselect {
    [[appController hostfile] clear];
}

- (void) willSelect {
    NSLog(@"hi there");
    [[appController hostfile] load];
}

@end
