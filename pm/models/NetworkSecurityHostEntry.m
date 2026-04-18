//  NetworkSecurityHostEntry.m
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import "NetworkSecurityHostEntry.h"
#import "c/parser/hosts.h"

@implementation NetworkSecurityHostEntry

@synthesize use, address, hostnames, comment;

- (id) init {
	self = [super init];
    if (self) {
        use = [NSNumber numberWithInteger:NSOnState];
        address = nil;
        hostnames = nil;
        comment = nil;
    }
	return self;
}

/// this checks the entry, then provides error logging on extraeneous entries to be researched

- (id) initWithCHostEntry:(NetworkSecurity_CHostEntry *) entry {
    NSLog(@"initWithCHostEntry");
    self = [super init];
	use = [NSNumber numberWithInteger:NSOnState];
	address = [NSString alloc];
	hostnames = [NSString alloc];
	comment = [NSString alloc];
	
	if (entry->address != NULL) {
        NSLog(@"entry->addressis %s", entry->address);
		address = [address initWithCString:entry->address encoding:NSUTF8StringEncoding];
	} else {
		address = [address init];
	}
	
	if (entry->hostnames != NULL) {
        NSLog(@"entry->hostnames is %s", entry->hostnames);
		hostnames = [hostnames initWithCString:entry->hostnames encoding:NSUTF8StringEncoding];
	} else {
		hostnames = [hostnames init];
	}
	
	if (entry->comment != NULL) {
        NSLog(@"entry->comment is %s", entry->comment);
		comment = [comment initWithCString:entry->comment encoding:NSUTF8StringEncoding];
	} else {
		comment = [comment init];
	}
	
	return self;
}

- (BOOL) isEqualToHostEntry:(NetworkSecurityHostEntry *) object {
    NSLog(@"isEqualToHostEntry");
    return [use isEqualToNumber: object.use] &&
    [address isEqualToString: object.address] &&
    [hostnames isEqualToString: object.hostnames] &&
    [comment isEqualToString: object.comment];
}

- (void) pushUndoState:(NSDictionary *)change withManager:(NSUndoManager *)undoManager forKeyPath:(NSString *) keyPath{
    NSLog(@"Undo edit with undoManager %@ can undo %hhd", undoManager, [undoManager canUndo]);
    id oldValue = [change objectForKey:NSKeyValueChangeOldKey];
    if (oldValue == [NSNull null]) {
        oldValue = nil;
    }
    NSLog(@"Old value is %@", oldValue);
    [[undoManager prepareWithInvocationTarget:self] setValue:oldValue forKeyPath:keyPath];
    NSString * undoActionName = [[NSBundle bundleForClass: [self class]] localizedStringForKey:@"Edit" value:@"" table:nil];
    [undoManager setActionName:undoActionName];

}

- (void) dealloc {
	[use release];
	[address release];
	[hostnames release];
	[comment release];
	[super dealloc];
}

#pragma mark -
#pragma mark Validation

- (BOOL) validateAddress:(id *)ioValue error:(NSError **)outError {
    NSLog(@"validateAddress");
    if (*ioValue != nil && NetworkSecurity_is_ip_address([*ioValue UTF8String])) {
        NSLog(@"Is ip");
        return YES;
    } else {
        NSLog(@"Not a valid ip");
        if (outError != NULL) {
            NSString * errorStr = [[NSBundle bundleForClass: [self class]] localizedStringForKey:@"Please enter a valid ip address" value:@"" table:nil];
            NSDictionary * userInfoDict = [NSDictionary dictionaryWithObject:errorStr
                                                                      forKey:NSLocalizedDescriptionKey];
            NSError *error = [NSError errorWithDomain:PM_HOST_ENTRY_ERROR_DOMAIN
                                                  code:PM_HOST_ENTRY_INVALID_IP    
                                              userInfo:userInfoDict];
            *outError = error;
        }
        return NO;
    }
}

- (BOOL) validateArrayOfHostnames:(NSArray *) hostNames {
    NSLog(@"validateArrayOfHostnames");
    BOOL result = YES;
    for (NSString * hostname in hostNames) {
        result = result && NetworkSecurity_is_hostname([hostname UTF8String]);
    }
    
    return result;
}

- (BOOL) validateHostnames:(id *)ioValue error:(NSError **) outError {
    NSLog(@"validateHostnames");
    NSLog(@"Hostnames validation");
    NSArray * hostNames = [*ioValue componentsSeparatedByString:@" "];
    if (*ioValue != nil && [self validateArrayOfHostnames:hostNames]) {
        NSLog(@"is hostname");
        return YES;
    } else {
        if (outError != NULL) {
            NSString * errorStr = [[NSBundle bundleForClass: [self class]] localizedStringForKey:@"Please enter a valid hostname" value:@"" table:nil];
            NSDictionary * userInfoDict = [NSDictionary dictionaryWithObject:errorStr
                                                                      forKey:NSLocalizedDescriptionKey];
            NSError *error = [NSError errorWithDomain:PM_HOST_ENTRY_ERROR_DOMAIN
                                                  code:PM_HOST_ENTRY_INVALID_HOSTNAME    
                                              userInfo:userInfoDict];
            *outError = error;
        }
        return NO;
    }
}

#pragma mark NSCoder methods

- (void) encodeWithCoder:(NSCoder *)aCoder {
    [aCoder encodeObject:use forKey:@"use"];
    [aCoder encodeObject:address forKey:@"address"];
    [aCoder encodeObject:hostnames forKey:@"hostnames"];
    [aCoder encodeObject:comment forKey:@"comment"];
}

- (id)initWithCoder:(NSCoder *)aDecoder {
    self = [super init];
    use = [[aDecoder decodeObjectForKey:@"use"] retain];
    address = [[aDecoder decodeObjectForKey:@"address"] retain];
    hostnames = [[aDecoder decodeObjectForKey:@"hostnames"] retain];
    comment = [[aDecoder decodeObjectForKey:@"comment"] retain];
    return self;
}

#pragma mark Observer helpers

- (void)addObserverForAll:(id)observer {
    [self addObserver:observer forKeyPath:@"use" options:NSKeyValueObservingOptionOld context:nil];
    [self addObserver:observer forKeyPath:@"address" options:NSKeyValueObservingOptionOld context:nil];
    [self addObserver:observer forKeyPath:@"hostnames" options:NSKeyValueObservingOptionOld context:nil];
    [self addObserver:observer forKeyPath:@"comment" options:NSKeyValueObservingOptionOld context:nil];
}

- (void)removeAllObservers:(id)observer {
    [self removeObserver:observer forKeyPath:@"use"];
    [self removeObserver:observer forKeyPath:@"address"];
    [self removeObserver:observer forKeyPath:@"hostnames"];
    [self removeObserver:observer forKeyPath:@"comment"];
}

#pragma mark Serialize to hosts file

- (NSString *)toString {
    NSString * line;
    if ([comment length] && [address length]) {
        assert([hostnames length]);
        line = [NSString stringWithFormat:@"%@\t%@ %@\n", address, hostnames, comment];
    } else if ([address length]) {
        line = [NSString stringWithFormat:@"%@\t%@\n", address, hostnames];
    } else {
        line = [NSString stringWithFormat:@"%@\n", comment];
    }
    return line;
}

/// Write to encoder file

- (void)writeToFileHandle:(NSFileHandle *)handle {
    
    if ([use integerValue] == NSOnState) {
        NSString *line = [self toString];
        NSLog(@"writeToFileHandle; %@", line);
        [handle writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
    }
}

@end
