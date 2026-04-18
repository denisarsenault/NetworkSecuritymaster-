//  NetworkSecurityApp
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Cocoa/Cocoa.h>
#import <SecurityInterface/SFAuthorizationView.h>
#import "pm/controllers/NetworkSecurityAppController.h"

@interface AppDelegate : NSObject <NSApplicationDelegate> {
    IBOutlet NetworkSecurityAppController * appController;
    NSWindow *window;
}

@property (assign) IBOutlet NetworkSecurityAppController * appController;
@property (assign) IBOutlet NSWindow *window;

@end
