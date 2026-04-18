//  NetworkSecurityListController.h
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>
#import "Common.h"
#import "pm/models/NetworkSecurityHostEntry.h"
#import "pm/models/NetworkSecurityFileModel.h"
#import "pm/utils/NetworkSecurityFileWriter.h"

@interface NetworkSecurityListController : NSArrayController {
    IBOutlet NSTableView * tableView;
    IBOutlet NSButton * showHideIPAddress;
    IBOutlet NSTextField * blockListCount;
}

- (BOOL) addtHostEntry:(NetworkSecurityHostEntry*)hostEntry index:(NSUInteger)index;
- (void)insertObject:(id)object afterArrangedObjectIndex:(NSUInteger)index;
//- (void)alertEnded:(NSAlert *)alert code:(int)aChoice context:(void *) v;

- (IBAction) insertHostEntry: (id)sender;
- (IBAction) confirmDeleteItem:(id)sender;
- (IBAction) showHideIPAddress:(id)sender;


@property (nonatomic, nonatomic, assign) IBOutlet NSTableView * tableView;
@property (nonatomic, nonatomic, assign) IBOutlet NSButton * showHideIPAddress;
@property (nonatomic, nonatomic, assign) IBOutlet NSTextField * blockListCount;
@end
