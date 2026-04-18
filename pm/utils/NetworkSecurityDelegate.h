//  NetworkSecurityApp
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>


@interface NetworkSecurityDelegate : NSObject {
@private
    int choice;
}

- (void)alertEnded:(NSAlert *)alert code:(int)choice context:(void *) v;

@property (assign) int choice;

@end
