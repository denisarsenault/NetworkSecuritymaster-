//
//  CleaningStatusTextTransformer.m
//  MacScan
//
//  Created by Programmer on 6/4/14.
//  Copyright (c) 2014 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import "CleaningStatusTextTransformer.h"

@implementation CleaningStatusTextTransformer

+ (Class)transformedValueClass {
    return [NSString class];
}

+ (BOOL)allowsReverseTransformation {
    return NO;
}

- (id)transformedValue:(id)value {
    if (value == nil){
        return value;
    }
    else if([value intValue] == CleaningItemStatusSkipped){
        return @"Skipped";
    }
    else if([value intValue] == CleaningItemStatusWaiting){
        return @"Waiting";
    }
    else if([value intValue] == CleaningItemStatusCleaning){
        return @"Cleaning";
    }
    else if([value intValue] == CleaningItemStatusQuarantining){
        return @"Quarantining";
    }
    else if([value intValue] == CleaningItemStatusRemoving){
        return @"Removing";
    }
    else if([value intValue] == CleaningItemStatusUnquarantining){
        return @"Unquarantining";
    }
    else if([value intValue] == CleaningItemStatusCleaned){
        return @"Cleaned";
    }
    else if([value intValue] == CleaningItemStatusQuarantined){
        return @"Quarantined";
    }
    else if([value intValue] == CleaningItemStatusRemoved){
        return @"Removed";
    }
    else if([value intValue] == CleaningItemStatusUnquarantined){
        return @"Unquarantined";
    }
    else if([value intValue] == CleaningItemStatusCleaningError){
        return @"Could not clean";
    }
    else if([value intValue] == CleaningItemStatusQuarantiningError){
        return @"Could not quarantine";
    }
    else if([value intValue] == CleaningItemStatusRemovingError){
        return @"Could not remove";
    }
    else if([value intValue] == CleaningItemStatusUnquarantiningError){
        return @"Could not unquarantine";
    }
    
    return nil;
}

@end
