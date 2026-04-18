//
//  UpdateController.h
//  MacScan
//
//  Created by Programmer on 6/27/14.
//  Copyright (c) 2014 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>

#define kMacScanMagicLocation [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/Hawksnest Softrware LLC/MacScan/lmdb.mgc"]
#define kMacScanDefinitionsLocation [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/Hawksnest Softrware LLC/MacScan/mddb"]
#define kMacScanBlocklistLocation [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/Hawksnest Softrware LLC/MacScan/tcbdb"]
//#define kMacScanApplicationSupportLocation [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/Hawksnest Softrware LLC/MacScan/"]   //disabled 10-7-14

#define kMacScanDefinitionsUpdateURL @"https://dl.Hawksnest Softrware LLC.com/files/mddb.zip"
#define kMacScanBlocklistUpdateURL @"https://dl.Hawksnest Softrware LLC.com/files/tcbdb.zip"   //set to @"http://192.168.1.1/test" for testing connection timeouts
#define kMacScanComboUpdateURL @"https://dl.Hawksnest Softrware LLC.com/files/combo.zip"

//delegate stuff
@class UpdateController;
@protocol UpdateControllerProtocol
- (void)didFinishLoadingUpdateVersionInfo:(NSDictionary *)updateInfo;  //define delegate method to be implemented within another class
- (void)unableToLoadUpdateVersionInfo;
- (void)didFinishDownloadingUpdate;
- (void)unableToDownloadUpdate;
@end

@interface UpdateController : NSObject <NSURLDownloadDelegate>{
    NSString *fileOriginPath;
    NSString *fileDestinationPath;
    NSURL *directoryURL;
    id defsDelegate;
}

@property (nonatomic,weak) id delegate;
//@property (weak) id<UpdateControllerProtocol> delegate;

- (void)getUpdateVersionInfoWithDelegate:(NSObject<UpdateControllerProtocol> *)delegate;
- (void)downloadDefinitionsUpdate:(BOOL)updateDefs andBlocklistUpdate:(BOOL)updateBlocklist withDelegate:(NSObject<UpdateControllerProtocol> *)delegate;

//+ (UpdateController *)sharedUpdateController; //disabled on 10-13-14
+ (id)sharedInstance;
@end
