//
//  Common.h
//  DomainBlock
//
//  Created by Nguyen Binh on 6/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>

@interface Common : NSObject

+ (void)setEnable:(BOOL) enable appHostRange:(NSMutableArray *)lines;
+ (NSInteger)countAppHostEntries:(NSArray *)lines;
+ (void)clearAppHostRange:(NSMutableArray *)lines;
+ (NSArray *)getAppHostRange:(NSArray *)lines;
+ (NSString *)internalSettingsFilePath;

@end
