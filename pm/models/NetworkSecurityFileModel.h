//  NetworkSecurityFileModel.h
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Cocoa/Cocoa.h>
#import "pm/utils/NetworkSecurityFileWriter.h"
#import "pm/auth/NetworkSecurityAuthorization.h"
#import "pm/controllers/NetworkSecurityListController.h"

extern NSMutableArray * NetworkSecurityhostsEntries;

@interface NetworkSecurityFileModel : NSObject {
@private
    NSUndoManager *undoManager;

    NetworkSecurityAuthorization *authorization;
    IBOutlet NetworkSecurityHostEntry *controller;
    BOOL needsLoad;
}

- (void) clear;
- (void) load;

- (NSUInteger) countOfHosts;
- (void) removeObjectFromHostsAtIndex:(NSUInteger) index;
- (id) objectInHostsAtIndex: (NSUInteger) index;
- (id) objectInHostsAtIndexes: (NSIndexSet *) range;
- (void)getHosts:(id *)aBuffer range:(NSRange)aRange;
- (void) insertObject:(id)object inHostsAtIndex:(NSUInteger) index;
- (NSMutableArray *) hosts;
- (void) setHosts:(NSMutableArray *)hosts;

@property (retain) NSUndoManager *undoManager;

/// Made public
@property (retain) NetworkSecurityFileModel *writer;
//@property (assign) NSMutableArray *hosts;
@property (retain) NetworkSecurityAuthorization *authorization;
@end
