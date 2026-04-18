//  NetworkSecurityParserCallbacks.m
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>
#import "pm/utils/NetworkSecurityParserCallbacks.h"
#import "pm/models/NetworkSecurityHostEntry.h"

/// We need a class here to find the NSBundle for string localization.
/// In case we run this as a Pref Pane, NSLocalizedString does not help, and since the
/// strings are needed outside a class, we just declare one here.
@interface LocalizationSupportClass: NSObject
@end

@implementation LocalizationSupportClass
@end


/// Defined in NetworkSecurityFileModel.m

extern NSMutableArray * NetworkSecurityhostsEntries;

/// Callback for the hosts file parser.

void NetworkSecurityonHostEntryFound(NetworkSecurity_CHostEntry * entry) {
    
	NetworkSecurityHostEntry * host_entry = [[NetworkSecurityHostEntry alloc] initWithCHostEntry:entry];
	[NetworkSecurityhostsEntries addObject:host_entry];
	[host_entry release];
    
    /// Determine host entry type
	NetworkSecurity_chostentry_destroy(entry);
}

/// Error handler for the hosts file parser

void NetworkSecurityonHostsParseError(NetworkSecurity_CHostEntryError * error) {
    LocalizationSupportClass *foo = [[LocalizationSupportClass alloc] init];
    NSBundle *myBundle = [NSBundle bundleForClass:[foo class]];

    dispatch_async(dispatch_get_main_queue(), ^{
        NSString *windowTitle = [myBundle localizedStringForKey:@"Parse error" value:@"" table:nil];
        NSString *errorFormatString = [myBundle localizedStringForKey:@"In /private/etc/hosts on line:%i %s\n\n%s\n\nShould this line be permanently removed from /private/etc/hosts?\nChoose no to quit Hosts and manually correct the error."
                                                                value:@""
                                                                table:nil];

        NSString *errorString = [NSString stringWithFormat:errorFormatString, error->linenumber, error->token, error->error];
        
        NSAlert *alert = [[NSAlert alloc] init];
        [alert setMessageText:windowTitle];
        [alert setInformativeText:errorString];
        [alert addButtonWithTitle:@"Yes"];
        [alert addButtonWithTitle:@"No"];
        if ([alert runModal] == NSModalResponseOK) {
            [[NSApplication sharedApplication] terminate:nil];
        }
    });

}
