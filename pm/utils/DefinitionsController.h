//
//  DefinitionsController.h
//  MacScan
//
//  Created by Programmer on 6/27/14.
//  Copyright (c) 2014 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>
#import "UpdateController.h"    //added 7-17-14

#define kMacScanDefinitionsLocation [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/Hawksnest Softrware LLC/MacScan/mddb"]
#define kMacScanDefinitionsDefaultLocation [[NSBundle mainBundle] pathForResource:@"mddb" ofType:nil]
#define kMacScanLMDBLocation [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/Hawksnest Softrware LLC/MacScan/lmdb.mgc"]
#define kMacScanLMDBDefaultLocation [[NSBundle mainBundle] pathForResource:@"lmdb.mgc" ofType:nil]
#define kMacScanBlocklistLocation [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/Hawksnest Softrware LLC/MacScan/tcbdb"]
#define kMacScanBlocklistDefaultLocation [[NSBundle mainBundle] pathForResource:@"tcbdb" ofType:nil]

@class DefinitionsController;
@protocol DefinitionsControllerProtocol
- (void)didFinishGettingPathInfo:(NSDictionary *)pathInfo;  //define delegate method to be implemented within another class
- (void)unableToGetPathInfo;
- (void)unableToMeetVersionRequirement;
@end

@interface DefinitionsController : NSObject <UpdateControllerProtocol>

@property (weak) id<DefinitionsControllerProtocol> delegate;

@property NSUInteger connectionCheckCount;

/// For malware definitions
- (NSString *)definitionsVersion;
- (NSDictionary *)definitionsDictionary;

/// For tracking cookie blocklist
- (NSString *)blocklistVersion;
- (NSDictionary *)blocklistDictionary;

/// Shared decoding of malware definition or tracking cookie blocklist dictionary
- (NSDictionary *)decodedDictionaryAtPath:(NSURL *)path;

- (NSArray *)parsedMalwareResults:(NSArray *)detectedMalware;

- (NSArray *)infoForFamiliesInSet:(NSSet *)familySet;

/// For getting the definitions and blocklist paths
- (void)getPathInfoWithUpdateCheck:(BOOL)shouldCheckForUpdates;

@end
