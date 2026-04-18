//  NetworkSecurityFileWriter.h
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>
#import "pm/utils/NetworkSecurityFileWriter.h"
#import "pm/auth/NetworkSecurityAuthorization.h"
#import "pm/controllers/NetworkSecurityListController.h"

@interface NetworkSecurityFileWriter : NSObject {
@private
    NetworkSecurityAuthorization *authorization;
}

+ (void) backupHostsFileWithExtension:(NSString *) extension;

- (void) writeHostEntries:(NSArray *) hostEntries;
- (void) getBlockListEntries:(NSArray *)hostEntries;

@end
