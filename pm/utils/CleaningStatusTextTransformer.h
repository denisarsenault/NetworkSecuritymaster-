//
//  CleaningStatusTextTransformer.h
//  MacScan
//
//  Created by Programmer on 6/4/14.
//  Copyright (c) 2014 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>
#import "CommonProtocols.h" //added 7-15-14

@interface CleaningStatusTextTransformer : NSValueTransformer

+ (Class)transformedValueClass;
+ (BOOL)allowsReverseTransformation;
- (id)transformedValue:(id)value;

@end
