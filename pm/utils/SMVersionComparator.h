//
//  SMVersionComparator.h
//  MacScan
//
//  Created by Programmer on 12/7/15.
//  Copyright © 2015 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//
//  Modified version of SUStandardVersionComparator from Sparkle
//  Used to compare version numbers when determining if we need to install a new scan daemon engine, etc in order to handle non-standard version numbers (i.e. 3.0.1b1, 3.3rc2, etc)

#import <Foundation/Foundation.h>

@interface SMVersionComparator : NSObject

/*!
 Returns a singleton instance of the comparator.
 */
+ (SMVersionComparator *)defaultComparator;

/*!
 Compares version strings through textual analysis.
 
 See the implementation for more details.
 */
- (NSComparisonResult)compareVersion:(NSString *)versionA toVersion:(NSString *)versionB;

@end
