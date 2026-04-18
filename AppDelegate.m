//  NetworkSecurityApp
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>

#import "AppDelegate.h"

@implementation AppDelegate

@synthesize appController, window;

- (void)applicationDidFinishLaunching:(NSNotification *)aNotification	{
    [appController setUp:[window undoManager]];
}


@end
