//
//  Common.m
//  Network Security
//
//  Created by Denis Arsenault on 6/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import "Common.h"
#import "Global.h"

@implementation Common

/// this is the default file location

+ (NSString *)internalSettingsFilePath
{
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
    NSString *applicationSupportDirectory = [paths firstObject];
    NSString *f = [applicationSupportDirectory stringByAppendingPathComponent:[NSString stringWithUTF8String:SETTINGS_PLIST_LOCATION]];
    NSString *folder = [f stringByDeletingLastPathComponent];
    if ([[NSFileManager defaultManager] fileExistsAtPath:folder] == NO) {
        [[NSFileManager defaultManager] createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:NULL];
    }
    return f;
}

+ (void)setEnable:(BOOL) enable appHostRange:(NSMutableArray *)lines
{
    NSRange range;
    range.location = NSNotFound;
    range.length = 0;
    for (int i=0; i < lines.count; i++) {
        if ([[lines[i] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqualToString:[NSString stringWithUTF8String:HOSTS_APP_BEGIN]]) {
            range.location = i;
            range.length += 1;
        }
        else if ([[lines[i] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqualToString:[NSString stringWithUTF8String:HOSTS_APP_END]]) {
            range.length += 1;
            break;
        }
        else if (range.location != NSNotFound) {
            range.length += 1;
        }
    }
    if (range.location != NSNotFound && range.length > 0) {
        for (NSInteger i = range.location + 1; i < range.length + range.location - 1; i++) {
            NSString *line = lines[i];
            if ([line hasPrefix:[NSString stringWithUTF8String:DISABLE_PREFIX]] && enable) {
                line = [line substringFromIndex:4];
                [lines replaceObjectAtIndex:i withObject:line];
            }
            else if (![line hasPrefix:[NSString stringWithUTF8String:DISABLE_PREFIX]] && !enable) {
                line = [[NSString stringWithUTF8String:DISABLE_PREFIX] stringByAppendingString:line];
                [lines replaceObjectAtIndex:i withObject:line];
            }
        }
    }
}

+ (void)clearAppHostRange:(NSMutableArray *)lines
{
    NSRange range;
    range.location = NSNotFound;
    range.length = 0;
    for (int i=0; i < lines.count; i++) {
        if ([[lines[i] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqualToString:[NSString stringWithUTF8String:HOSTS_APP_BEGIN]]) {
            range.location = i;
            range.length += 1;
        }
        else if ([[lines[i] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqualToString:[NSString stringWithUTF8String:HOSTS_APP_END]]) {
            range.length += 1;
            break;
        }
        else if (range.location != NSNotFound) {
            range.length += 1;
        }
    }
    if (range.location != NSNotFound && range.length > 0) {
        [lines removeObjectsInRange:range];
    }
}

+ (NSArray *)getAppHostRange:(NSArray *)lines {
    NSRange range;
    range.location = NSNotFound;
    range.length = 0;
    for (int i=0; i < lines.count; i++) {
        if ([[lines[i] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqualToString:[NSString stringWithUTF8String:HOSTS_APP_BEGIN]]) {
            range.location = i;
            range.length += 1;
        }
        else if ([[lines[i] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqualToString:[NSString stringWithUTF8String:HOSTS_APP_END]]) {
            range.length += 1;
            break;
        }
        else if (range.location != NSNotFound) {
            range.length += 1;
        }
    }
    return [lines subarrayWithRange:range];
}

+ (NSInteger)countAppHostEntries:(NSArray *)lines
{
    NSRange range;
    range.location = NSNotFound;
    range.length = 0;
    for (int i=0; i < lines.count; i++) {
        if ([[lines[i] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqualToString:[NSString stringWithUTF8String:HOSTS_APP_BEGIN]]) {
            range.location = i;
            range.length += 1;
        }
        else if ([[lines[i] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqualToString:[NSString stringWithUTF8String:HOSTS_APP_END]]) {
            range.length += 1;
            break;
        }
        else if (range.location != NSNotFound) {
            range.length += 1;
        }
    }
    return range.length > 2 ? range.length - 2 : 0;
}

@end
