//  NetworkSecurityApp
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//
#import <PreferencePanes/PreferencePanes.h>
#import "pm/controllers/NetworkSecurityAppController.h"

@interface HostsPrefpane : NSPreferencePane {
@private
    NetworkSecurityAppController * appController;
    NSWindow *window;
}

- (void)mainViewDidLoad;

@property (assign) IBOutlet NetworkSecurityAppController *appController;
@property (assign) IBOutlet NSWindow *window;
@end
