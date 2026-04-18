//  NetworkSecurityListController.m
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import "CommonProtocols.h"
#import "pm/controllers/NetworkSecurityListController.h"
#import "pm/utils/NetworkSecurityFileWriter.h"
#import "pm/models/NetworkSecurityFileModel.h"

#define NSHostEntryDataType @"com.Hawksnest Softrware LLC.NetworkSecurityHostEntry"

@implementation NetworkSecurityListController

@synthesize tableView;
@synthesize showHideIPAddress;
@synthesize blockListCount;

- (id) initWithCoder:(NSCoder *)aDecoder {
    
    self = [super initWithCoder:aDecoder];
    
    /// Filter default rules, comments and empty lines.
    self.clearsFilterPredicateOnInsertion = NO;
    NSString * predicate = @"(NOT (hostnames in { '', 'localhost', 'broadcasthost' }) AND (address != '')) OR (comment == NIL)";
    self.filterPredicate = [NSPredicate predicateWithFormat:predicate];
    return self;
}

- (BOOL) addtHostEntry:(NetworkSecurityHostEntry*)hostEntry index:(NSUInteger)index {
    NetworkSecurityHostEntry * newEntry = [[NetworkSecurityHostEntry alloc] init];

    NSUInteger atIndex = index;
    if (atIndex == NSNotFound) {
        [self addObject:newEntry];

        /// New item is automatically selected.
        atIndex = [self selectionIndex];
    } else {
        [self insertObject:newEntry afterArrangedObjectIndex:atIndex];
        atIndex++;
    }

    [newEntry release];
    return FALSE;
}


- (IBAction)ClearDatabase:(id)sender {
    [NetworkSecurityFileModel clear];
}

/// Create a new row in NetworkSecurityHostEntry

- (IBAction) insertHostEntry:(id)sender;
{
    NetworkSecurityHostEntry * newEntry = [[NetworkSecurityHostEntry alloc] init];
    
    NSUInteger atIndex = [self selectionIndex];
    if (atIndex == NSNotFound) {
        [self addObject:newEntry];
        
        /// New item is automatically selected.
        atIndex = [self selectionIndex];
    } else {
        [self insertObject:newEntry afterArrangedObjectIndex:atIndex];
        atIndex++;
    }
    
    [newEntry release];
    [tableView editColumn:1 row:atIndex withEvent:nil select:YES];
}

/// Delete a row

- (IBAction) confirmDeleteItem:(id)sender {

    /// Get the index of the row to remove
    NSUInteger atIndex = [self selectionIndex];
    NetworkSecurityHostEntry *entry = [[self arrangedObjects] objectAtIndex:atIndex];
    
    NSString *title = [[NSBundle bundleForClass: [self class]] localizedStringForKey:@"Confirm deletion" value:@"" table:nil];
    NSString *description = [[NSBundle bundleForClass: [self class]] localizedStringForKey:@"Are you sure you want to permanently remove:\n%@ from /etc/hosts?" value:@"" table:nil];
    description = [NSString stringWithFormat:description, [entry toString]];
    
    NSAlert *alert = [[NSAlert alloc] init];
    [alert setMessageText:title];
    [alert setInformativeText:description];
    [alert addButtonWithTitle:@"Yes"];
    [alert addButtonWithTitle:@"No"];
    [alert runModal];
    [self remove:nil];
}

- (void)insertObject:(id)object afterArrangedObjectIndex:(NSUInteger)index {
    /// Get selected object and it's index in the content array
    id selectedObject = [[self arrangedObjects] objectAtIndex:index];
    NSUInteger realIndex = [[self content] indexOfObject:selectedObject];

    
    /// Get binding and send message to insert object in content array.
    /// No you can't write to 'content', it is a proxy object.
    NSDictionary * bindingInfo = [self infoForBinding:@"contentArray"];
    [[bindingInfo valueForKey:NSObservedObjectKey]
     insertValue:object atIndex:realIndex + 1
     inPropertyWithKey:[bindingInfo valueForKey:NSObservedKeyPathKey]
    ];
    
    /// Update view
    [self rearrangeObjects];
    
    /// Make tab work correctly.
    [self setSelectionIndex:index + 1];
}

- (void)tableView:(NSTableView *)tableView willDisplayCell:(nonnull id)cell forTableColumn:(nullable NSTableColumn *)tableColumn row:(NSInteger)row {

}

- (void)tableView:(NSTableView *)tableView sortDescriptorsDidChange:(NSArray *)oldDescriptors {
    [NSHost sortUsingDescriptors:tableView.sortDescriptors];
    [tableView reloadData];
    
}

/// The only essential/required tableview dataSource method.
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {
    return self.tableView.retainCount;
}

- (void)setTableView:(NSTableView *)tableViewArgument {
    
    [self willChangeValueForKey:@"tableView"];
    tableView = tableViewArgument;
    
    NSUInteger rowCount = [NetworkSecurityhostsEntries count];;
    
    blockListCount.cell.stringValue = [NSString stringWithFormat:@"%ld",rowCount ]; //[NSString stringWithFormat: @"%ld", (long)month];
    
    if ([tableView.tableColumns.firstObject.headerCell.title isEqualToString:@"IP Address"]) {
        tableView.tableColumns.firstObject.hidden = TRUE;
    } else {
        tableView.tableColumns.firstObject.hidden = FALSE;
    }
    
    /// Enable drag and drop
    [tableView registerForDraggedTypes:[NSArray arrayWithObject:NSHostEntryDataType]];
    [self didChangeValueForKey:@"tableView"];
    
}

-(NSView *)tableView:(NSTableView *)tableView viewForTableColumn:(NSTableColumn *)tableColumn row:(NSInteger)row {
    NSString *columnIdentifier = tableColumn.identifier;
    NSString *buttonIdentifier = showHideIPAddress.identifier;
    NSTableCellView *cell = [tableView makeViewWithIdentifier:columnIdentifier owner:self];
    
    /// Set the blocklist count
   // NSLog(@" Number of Rows %ld", [numberOfRowsInTableView:tableView];
    blockListCount.cell.stringValue = [NSString stringWithFormat:@"%ld", tableView.numberOfRows]; //[NSString stringWithFormat: @"%ld", (long)month];
    
    if ([columnIdentifier isEqualToString:@"iPAddress"] && [buttonIdentifier isEqualToString:@"Hide IP Address"]) {
        cell.textField.hidden = TRUE;
    } else {
        cell.textField.hidden = FALSE;
    }
    
    return cell;
}

- (IBAction)showHideIPAddress:(id)sender {
    NSString *showButton = ((NSButton *)sender).title;
    if ([showButton isEqualToString:@"Hide IP Address"]){
        ((NSButton *)sender).title = @"Show IP Address";
        ((NSButton *)sender).highlighted = FALSE;
        tableView.tableColumns.firstObject.hidden = TRUE;
    } else {
        ((NSButton *)sender).title = @"Hide IP Address";
        tableView.tableColumns.firstObject.hidden = FALSE;
    }
    
    /// Update view
    [self rearrangeObjects];
}

- (IBAction)LoadBlockList:(id)sender {
    
    /// Get the MacScan Blocklist Entries
    
    NetworkSecurityFileWriter *writer = [[NetworkSecurityFileWriter alloc] init];
    [writer getBlockListEntries:(NSArray *)NetworkSecurityhostsEntries];
    
    NSString *loadButton = ((NSButton *)sender).title;
    if ([loadButton isEqualToString:@"Load BlockList"]){
        ((NSButton *)sender).title = @"BlockList Loaded";
        ((NSButton *)sender).highlighted = FALSE;
    } else if ([loadButton isEqualToString:@"Reload BlockList"]){
        ((NSButton *)sender).title = @"Load BlockList";
        ((NSButton *)sender).title = @"Load Failed";
    } else {
        ((NSButton *)sender).title = @"Load Failed";
    }
    /// Update view
    [self rearrangeObjects];
}

-(void)loadPlist:(id)sender {
    NSOpenPanel *panel = [[NSOpenPanel alloc] init];
    [panel setTitle:@"Load Plist file"];
    [panel setCanChooseDirectories:NO];
    [panel setCanChooseFiles:YES];
    [panel setCanSelectHiddenExtension:YES];
    [panel setLevel:NSModalPanelWindowLevel];
    [panel beginWithCompletionHandler:^(NSModalResponse result) {
        if (result == NSModalResponseOK) {
            [[NSFileManager defaultManager] removeItemAtPath:[Common internalSettingsFilePath] error:NULL];
            [[NSFileManager defaultManager] copyItemAtURL:panel.URL toURL:[NSURL fileURLWithPath:[Common internalSettingsFilePath]] error:NULL];
            NSURL*  plistFile = [[panel URLs] objectAtIndex:0];
            [self loadPlistURL:plistFile ];
            // Open  the document.

        }
    }];
}

//-(void)saveToHosts:(id)sender {
//    [[HelperComm sharedInstance] readHostsFile:^(NSString *hosts, NSError *error) {
//        NSMutableArray *lines = [[hosts componentsSeparatedByString:@"\n"] mutableCopy];
//        [Common clearAppHostRange:lines];
//        [lines addObject:[NSString stringWithUTF8String:HOSTS_APP_BEGIN]];
//        for (int i=0; i < self.hosts.count; i++) {
//            DomainTableEntry *entry = self.hosts[i];
//            if (entry.enable) {
//                [lines addObject:[NSString stringWithFormat:@"0.0.0.0\t%@", entry.domain]];
//                [lines addObject:[NSString stringWithFormat:@"0.0.0.0\twww.%@", entry.domain]];
//                [lines addObject:[NSString stringWithFormat:@"::\t%@", entry.domain]];
//                [lines addObject:[NSString stringWithFormat:@"::\twww.%@", entry.domain]];
//            }
//        }
//        [lines addObject:[NSString stringWithUTF8String:HOSTS_APP_END]];
//        dispatch_async(dispatch_get_main_queue(), ^{
//            [self saveLinesToHostsFile:lines completion:^(NSError *error) {
//                NSLog(@"[HFE] Save domains to /private/etc/hosts error = %@", error != nil ? error : @"SUCCESS");
//
//                [self updateHostsCount];
//                [[HelperComm sharedInstance] killmDNSResponder:^{
//
//                }];
//            }];
//        });
//    }];
//}

-(void)loadPlistURL:(NSURL *)plistFile
{
    NSString *localPath = [plistFile path];
    if ([[NSFileManager defaultManager] fileExistsAtPath:localPath]) {
        
        NSDictionary *blocklistDict = nil;
        NSString *secondaryDomainString = nil;
        
        blocklistDict = [NSDictionary dictionaryWithContentsOfURL:plistFile];
        
//        NSDictionary *dict  = [NSDictionary dictionaryWithContentsOfURL:plistFile];
        if (blocklistDict) {
            NSArray *blocklistedDomainArray = [blocklistDict valueForKeyPath:@"domains.Block"];   /// Need to keep this as "Blacklisted" until we can update the malware defs generator to increment the minimum version requirement so we don't break things for existing users
            NSMutableOrderedSet *blocklistedDomainSet = [[NSMutableOrderedSet alloc] init];
            [blocklistedDomainSet addObjectsFromArray:blocklistedDomainArray];
            for(NSString *domainString in blocklistedDomainArray){
                [NetworkSecurityhostsEntries addObject:[NSString stringWithFormat:@"0.0.0.0\t%@", domainString]];
                secondaryDomainString = [NSString stringWithFormat:@".%@", domainString];
                [blocklistedDomainSet addObject:secondaryDomainString];
                [NetworkSecurityhostsEntries addObject:[NSString stringWithFormat:@"0.0.0.0\twww.%@", domainString]];
                secondaryDomainString = [NSString stringWithFormat:@".%@", domainString];
                [blocklistedDomainSet addObject:secondaryDomainString];
                [NetworkSecurityhostsEntries addObject:[NSString stringWithFormat:@"::\t%@", domainString]];
                secondaryDomainString = [NSString stringWithFormat:@".%@", domainString];
                [blocklistedDomainSet addObject:secondaryDomainString];
                [NetworkSecurityhostsEntries addObject:[NSString stringWithFormat:@"::\twww.%@", domainString]];
                secondaryDomainString = [NSString stringWithFormat:@".%@", domainString];
                [blocklistedDomainSet addObject:secondaryDomainString];
            }

            /// If we sort the domain array when generating the tracking cookie blocklist (before uploading to the server), we might not need to sort it here, which could save some time
//            [blocklistedDomainSet sortUsingComparator:^(id obj1, id obj2){
//                return [obj1 caseInsensitiveCompare:obj2];
//            }];
            
            /// Blodllist is sorted at this point, we need to construct the completed array of values
        }
        else {
//            self.saveButton.enabled = NO;
//            [self updateHostsCount];
            NSLog(@"[HFE] Failed to load Plist file");
        }
    }
    else {
//        self.hosts = @[];
//        [self.tableView reloadData];
//        self.saveButton.enabled = NO;
//        [self updateHostsCount];
    }
}

@end
