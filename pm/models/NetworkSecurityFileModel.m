//  NetworkSecurityFileModel.m
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import "c/parser/hostsparser.h"
#import "pm/NetworkSecurityConstants.h"
#import "pm/models/NetworkSecurityFileModel.h"
#import "pm/models/NetworkSecurityHostEntry.h"
#import "pm/utils/NetworkSecurityFileWriter.h"
#import "pm/models/NetworkSecurityFileModel.h"
#import "pm/utils/NetworkSecurityParserCallbacks.h"

/// The hosts array, initialized by NetworkSecurityFileModel.initialize

NSMutableArray * NetworkSecurityhostsEntries;

@implementation NetworkSecurityFileModel

@synthesize undoManager, authorization;

#pragma mark class methods

/// This fetches the current host

+ (void) initialize {
    if (self == [NetworkSecurityFileModel class]) {
        
        /// Initialize hosts array
        NetworkSecurityhostsEntries = [NSMutableArray new];
        
        /// Initialize hosts default storage for storing data
        NSData * current_hosts_archive = [NSKeyedArchiver archivedDataWithRootObject:NetworkSecurityhostsEntries];
        NSMutableDictionary *defaults = [NSMutableDictionary dictionaryWithObject:current_hosts_archive forKey:NSHostDefaultsKey];
        [[NSUserDefaults standardUserDefaults] registerDefaults:defaults];
    }
}

#pragma mark Constructs for Host objects for using KVC

- (NSUInteger) countOfHosts {
    return [NetworkSecurityhostsEntries count];
}

- (id) objectInHostsAtIndex: (NSUInteger) index {
    return [NetworkSecurityhostsEntries objectAtIndex:index];
}

- (id) objectInHostsAtIndexes: (NSIndexSet *) range {
    return [NetworkSecurityhostsEntries objectsAtIndexes:range];
}

- (void)getHosts:(id *)aBuffer range:(NSRange)aRange {
    return [NetworkSecurityhostsEntries getObjects:aBuffer range:aRange];
}

#pragma mark

/// insert in host files

- (void) :(id)object inHostsAtIndex:(NSUInteger) index {
    
    NSLog(@"Delete/inserting in hosts");
    [NetworkSecurityhostsEntries insertObject:object atIndex:index];
    [object addObserverForAll:self];
    
    if (undoManager != nil) {
        [[undoManager prepareWithInvocationTarget:self] removeObjectFromHostsAtIndex:index];
        if ([undoManager isUndoing]) {
            NSString * undoActionName = [[NSBundle bundleForClass: [self class]] localizedStringForKey:@"Delete host entry" value:@"" table:nil];
            [undoManager setActionName:undoActionName];
        } else {
            NSString * undoActionName = [[NSBundle bundleForClass: [self class]] localizedStringForKey:@"Insert host entry" value:@"" table:nil];
            [undoManager setActionName:undoActionName];
        }
    }
}

/// Remove object from Host

- (void) removeObjectFromHostsAtIndex:(NSUInteger) index {
    
    if (undoManager != nil) {
        NetworkSecurityHostEntry * deletedObject = [NetworkSecurityhostsEntries objectAtIndex:index];
        [undoManager removeAllActionsWithTarget:deletedObject];
        [[undoManager prepareWithInvocationTarget:self] insertObject:deletedObject inHostsAtIndex:index];
        if ([undoManager isUndoing]) {
            NSString * undoActionName = [[NSBundle bundleForClass: [self class]] localizedStringForKey:@"Insert host entry" value:@"" table:nil];
            [undoManager setActionName:undoActionName];
        } else {
            NSString * undoActionName = [[NSBundle bundleForClass: [self class]] localizedStringForKey:@"Delete host entry" value:@"" table:nil];
            [undoManager setActionName:undoActionName];        
        }
    }
    [[NetworkSecurityhostsEntries objectAtIndex:index] removeAllObservers:self];
    [NetworkSecurityhostsEntries removeObjectAtIndex:index];
}

/// Fetch the Host Entries

#pragma mark Get Host Entries

- (NSMutableArray *) hosts {
    return NetworkSecurityhostsEntries;
}

- (void) setHosts:(NSMutableArray *)hosts {
    if (! [hosts isEqualTo:NetworkSecurityhostsEntries]) {
        [self willChangeValueForKey:@"hosts"];
        [hosts retain];
        [NetworkSecurityhostsEntries release];
        NetworkSecurityhostsEntries = hosts;
        [self didChangeValueForKey:@"hosts"];
        assert(NO);
    }
}

#pragma mark Drag and Drop

- (BOOL)tableView:(NSTableView *)tableView writeRowsWithIndexes:(NSIndexSet *)rowIndexes toPasteboard:(NSPasteboard*)pboard
{
    /// Copy the row numbers to the pasteboard.
    NSData *data = [NSKeyedArchiver archivedDataWithRootObject:rowIndexes];
    [pboard declareTypes:[NSArray arrayWithObject:NSHostEntryDataType] owner:self];
    [pboard setData:data forType:NSHostEntryDataType];
    return YES;
}

- (NSDragOperation)tableView:(NSTableView*)tableView validateDrop:(id <NSDraggingInfo>)info proposedRow:(NSInteger)row proposedDropOperation:(NSTableViewDropOperation)op
{
    /// Add code here to validate the drop
    NSLog(@"validate Drop");
    if (op == NSTableViewDropOn || row >= [tableView numberOfRows]) {
        return NSDragOperationNone;
    }
    return NSDragOperationEvery;
}

- (BOOL)tableView:(NSTableView *)aTableView acceptDrop:(id <NSDraggingInfo>)info
              row:(NSInteger)row dropOperation:(NSTableViewDropOperation)operation
{
    NSPasteboard* pboard = [info draggingPasteboard];
    NSData* rowData = [pboard dataForType:NSHostEntryDataType];
    NSIndexSet* rowIndexes = [NSKeyedUnarchiver unarchiveObjectWithData:rowData];
    NSInteger dragRow = [rowIndexes firstIndex];
    
    /// Move the specified row to its new location...
    NetworkSecurityHostEntry * entry = [[controller arrangedObjects] objectAtIndex:dragRow];
    NetworkSecurityHostEntry * targetEntry = [[controller arrangedObjects] objectAtIndex:row];
    
    NSUInteger index = [NetworkSecurityhostsEntries indexOfObject:entry];
    [self removeObjectFromHostsAtIndex:index];
    
    /// Get the targetIndex from NetworkSecurityhostsEntries
    NSUInteger targetIndex = [NetworkSecurityhostsEntries indexOfObject:targetEntry];
    
    /// Insert NetworkSecurity
    [self insertObject:entry inHostsAtIndex:targetIndex];
    
    return YES;
}


#pragma mark Observers

- (void) observeValueForKeyPath:(NSString *)keyPath ofObject:(id)object change:(NSDictionary *)change context:(void *)context {
    
    /// Check authorization for change permissions
    [authorization obtain];
    
    /// Provide on enalble/disable for entry
    if (undoManager != nil && [object isKindOfClass:[NetworkSecurityHostEntry class]]) {
        [object pushUndoState:change withManager:undoManager forKeyPath:keyPath];
    }
    
    /// Disable sudden termination to make sure that we don't get the defaults and /etc/hosts running out of sync.
    [[NSProcessInfo processInfo] disableSuddenTermination];
    
    /// Update stored defaults
    NSData * currentHostsArchive = [NSKeyedArchiver archivedDataWithRootObject:NetworkSecurityhostsEntries];
    [[NSUserDefaults standardUserDefaults] setObject:currentHostsArchive forKey:NSHostDefaultsKey];
    
    /// Update private/etc/hosts
    [_writer writeHostEntries:NetworkSecurityhostsEntries];
    
    /// Enable sudden termination
    [[NSProcessInfo processInfo] enableSuddenTermination];
}

#pragma mark Private methods

- (void) insertInactiveItems:(NSMutableArray *)parsed_data {
    NSData * stored_items_data = [[NSUserDefaults standardUserDefaults] objectForKey:NSHostDefaultsKey];
    NSMutableArray * stored_items = [NSKeyedUnarchiver unarchiveObjectWithData:stored_items_data];
    [stored_items enumerateObjectsUsingBlock:^(id obj, NSUInteger idx, BOOL *stop) {
        if ([[obj use] integerValue] == NSOffState) {
            @try {
                [NetworkSecurityhostsEntries insertObject:obj atIndex:idx];
            }
            @catch (NSException *exception) {
                [NetworkSecurityhostsEntries addObject:obj];
            }
        }
    }];
}

#pragma mark Initializers

- (id)init
{
    self = [super init];
    if (self) {
        _writer = [[NetworkSecurityFileWriter alloc] init];
        
        /// Backup host file to host.bck
        [NetworkSecurityFileWriter backupHostsFileWithExtension:@"bck"];
        
        /// Parse hosts file.
        needsLoad = YES;
        [self load];
    }
    
    return self;
}

- (void) clear {
    
    NSLog(@"== Clear called");
    for (NetworkSecurityHostEntry * entry in NetworkSecurityhostsEntries) {
        [entry removeAllObservers:self];
    }
    
    /// Remove observer before clearing array to avoid update of hosts file.
    [self removeObserver:self forKeyPath:@"hosts"];
    [NetworkSecurityhostsEntries removeAllObjects];
    
    needsLoad = YES;
}

-(void) load {
    
    if (needsLoad) {
        [self willChangeValueForKey:@"hosts"];
        
        /// Disable sudden termination to allow for saving of entries
        [[NSProcessInfo processInfo] disableSuddenTermination];
        
        /// Make sure we have current backup of host file
        [NetworkSecurityFileWriter backupHostsFileWithExtension:@"bck"];
        
        /// Host file parser logic call
        NetworkSecurityparsefile(NSHostFileLocation, NetworkSecurityonHostEntryFound, nil); // NetworkSecurityonHostsParseError
        
        /// Populate the NetworkSecurityhostsEntries array
        [self insertInactiveItems:NetworkSecurityhostsEntries];
        
        /// Observe for existing items for changes.
        for (NetworkSecurityHostEntry * entry in NetworkSecurityhostsEntries) {
            [entry addObserverForAll:self];
            
        }
        
        /// Observe hosts array for inserts and removal.
        [self addObserver:self forKeyPath:@"hosts" options:0 context:nil];
        needsLoad = NO;
        
        /// Enable sudden termination
        [[NSProcessInfo processInfo] enableSuddenTermination];
        [self didChangeValueForKey:@"hosts"];
    }
}

- (void)dealloc
{
    [NetworkSecurityhostsEntries release];
    [undoManager release];
    [authorization release];
    [_writer release];
    
    [super dealloc];
}

- (void)insertObject:(id)object inHostsAtIndex:(NSUInteger)index {
}

@end
