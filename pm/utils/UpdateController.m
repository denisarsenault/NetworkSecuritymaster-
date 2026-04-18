//
//  UpdateController.m
//  Network Security
//
//  Created by Denis Arsenault on 6/27/23.
//  Copyright (c) 2023 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import "UpdateController.h"
#import "LogController.h"

#import "AppDelegate.h" //added 10-7-14 for application support directory creation

@implementation UpdateController

@synthesize delegate;

/*
+ (UpdateController *)sharedUpdateController {  //does this need to be a shared instance instead?   //disabled on 10-13-14
    static dispatch_once_t onceToken;
    static UpdateController *shared;
    dispatch_once(&onceToken, ^{
        shared = [UpdateController new];
    });
    return shared;
}
*/

+ (id)sharedInstance
{
    // structure used to test whether the block has completed or not
    static dispatch_once_t p = 0;
    
    // initialize sharedObject as nil (first call only)
    __strong static id _sharedObject = nil;
    
    // executes a block object once and only once for the lifetime of an application
    dispatch_once(&p, ^{
        _sharedObject = [[self alloc] init];
    });
    
    // returns the same object each time
    return _sharedObject;
}

- (id)init
{
    self = [super init];
    if (self != nil) {
        //do our initialization here
        
    }
    return self;
}

- (void)getUpdateVersionInfoWithDelegate:(NSObject<UpdateControllerProtocol> *)myDelegate
{
    /// Persist xmlData outside completion block
    __block NSMutableData *xmlData = [[NSMutableData alloc] init];
    
    NSURL *url = [NSURL URLWithString:@"https://dl.Hawksnest Softrware LLC.com/versions.plist"];
    NSURLRequest *request = [NSURLRequest requestWithURL:url cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:30.0];
    
    [NSURLConnection sendAsynchronousRequest:request
                                       queue:[NSOperationQueue mainQueue]   //changed on 11-25-14 for a possible bug fix, was originally "queue"
                           completionHandler:^(NSURLResponse *response, NSData *data, NSError *error){
                               if (error) {
                                   xmlData = nil;
                                   LogController *logController = [LogController sharedInstance];
                                   [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"Get update info request failure: %@", error.localizedDescription]}];
                                   [myDelegate unableToLoadUpdateVersionInfo];
                               }
                               else {
                                   [xmlData appendData:data];
                                   
                                   NSError *plistError = nil;
                                   NSDictionary *temp = (NSDictionary *)[NSPropertyListSerialization
                                                                         propertyListWithData:xmlData
                                                                         options:0
                                                                         format:NULL
                                                                         error:&plistError];
                                   if (!temp) {
                                       LogController *logController = [LogController sharedInstance];
                                       [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"Get update info serialization failure: %@", plistError]}];
                                       [myDelegate unableToLoadUpdateVersionInfo];
                                   }
                                   else {
                                       if([[temp objectForKey:@"mddb"] isKindOfClass:[NSString class]] && [[temp objectForKey:@"tcbdb"] isKindOfClass:[NSString class]] && [[temp objectForKey:@"minimumEngineVersion"] isKindOfClass:[NSString class]]){
                                           //update is valid
                                           [myDelegate didFinishLoadingUpdateVersionInfo:temp];
                                       }
                                       else {
                                           LogController *logController = [LogController sharedInstance];
                                           [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : @"Get update info failure: Invalid format"}];
                                           [myDelegate unableToLoadUpdateVersionInfo];
                                       }
                                   }
                               }
                           }];
}

- (void)downloadDefinitionsUpdate:(BOOL)updateDefs andBlocklistUpdate:(BOOL)updateBlocklist withDelegate:(NSObject<UpdateControllerProtocol> *)myDelegate
{
    defsDelegate = myDelegate;  /// Do we need to nil this out after we're done with it?
    if(updateDefs && updateBlocklist){
        
        /// Download combo updater
        [self startDownloadingUpdateWithPath:kMacScanComboUpdateURL];
    }
    else if(updateDefs && !updateBlocklist){
        
        /// Download defs update only
        [self startDownloadingUpdateWithPath:kMacScanDefinitionsUpdateURL];
    }
    else if(!updateDefs && updateBlocklist){
        
        /// Download blocklist update only
        [self startDownloadingUpdateWithPath:kMacScanBlocklistUpdateURL];
    }
    else {
        
        ///Don't download anything, we should never reach this
        LogController *logController = [LogController sharedInstance];
        [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : @"Invalid download request"}];
        [defsDelegate unableToDownloadUpdate];
    }
}

- (void)startDownloadingUpdateWithPath:(NSString *)updatePath
{
    directoryURL = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:[[NSProcessInfo processInfo] globallyUniqueString]] isDirectory:YES];
    NSError *error;
    if(![[NSFileManager defaultManager] createDirectoryAtURL:directoryURL withIntermediateDirectories:YES attributes:nil error:&error]){
        LogController *logController = [LogController sharedInstance];
        [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"Temporary directory creation failure: %@", error]}];
        [defsDelegate unableToDownloadUpdate];
    }
    else {
        NSString *fileName = [NSString stringWithFormat:@"%@_%@", [[NSProcessInfo processInfo] globallyUniqueString], [updatePath lastPathComponent]];
        NSURL *fileURL = [directoryURL URLByAppendingPathComponent:fileName];
        
        fileOriginPath = [NSString stringWithString:updatePath];
        
        /// Create the request.
        NSURLRequest *theRequest = [NSURLRequest requestWithURL:[NSURL URLWithString:updatePath]
                                                    cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                timeoutInterval:30.0];
        
        // Create the connection with the request and start loading the data.
        NSURLDownload  *theDownload = [[NSURLDownload alloc] initWithRequest:theRequest
                                                                    delegate:self];
        if (theDownload) {
            
            /// Set the destination file.
            [theDownload setDestination:[fileURL path] allowOverwrite:NO];
            [theDownload setDeletesFileUponFailure:YES];
        } else {
            
            /// inform the user that the download failed.
            /// does this ever get called? do we need to log the failure here and return, or do so in the didFailWithError method?
            LogController *logController = [LogController sharedInstance];
            [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : @"Couldn't create download connection"}];
            [self cleanupTemporaryItems];
            [defsDelegate unableToDownloadUpdate];
        }
    }
}

- (void)download:(NSURLDownload *)download didCreateDestination:(NSString *)path
{
    fileDestinationPath = [NSString stringWithString:path];
}

- (void)download:(NSURLDownload *)download didFailWithError:(NSError *)error
{
    /// Dispose of any references to the download object
    /// that your app might keep.
    
    /// Inform the user.
    LogController *logController = [LogController sharedInstance];
    [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"Download failed: %@ %@", [error localizedDescription],
                                                                                                             [[error userInfo] objectForKey:NSURLErrorFailingURLStringErrorKey]]}];
    [self cleanupTemporaryItems];
    [defsDelegate unableToDownloadUpdate];
}

- (void)downloadDidFinish:(NSURLDownload *)download
{
    /// Dispose of any references to the download object
    /// that your app might keep.
    
    /// Do something with the data.
    
    ///Unzipping
    ///Make sure it's a regular file before unzipping?
	
    NSTask *dittoTask = [[NSTask alloc] init];
    dittoTask.launchPath = @"/usr/bin/ditto";
    dittoTask.arguments = @[@"-k", @"-x", fileDestinationPath, [fileDestinationPath stringByDeletingLastPathComponent]];
    
    dittoTask.standardOutput = [NSPipe pipe];
    dittoTask.standardError = dittoTask.standardOutput;
    
    __unsafe_unretained typeof(self) weakSelf = self;
    [[dittoTask.standardOutput fileHandleForReading] setReadabilityHandler:^(NSFileHandle *file) {
        //NSData *data = [file availableData]; // this will read to EOF, so call only once
        //(@"Task output! %@", [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding]);
    }];
    
    [dittoTask setTerminationHandler:^(NSTask *task) {
        
        // do your stuff on completion
        int status = [task terminationStatus];
		if (status == 0) {
            //dittoTask task succeeded
            [weakSelf validateDownload];
		}
		else {
            LogController *logController = [LogController sharedInstance];
            [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"Failed to extract update archive: %i", [task terminationStatus]]}];
            [weakSelf cleanupTemporaryItems];
            [self->defsDelegate unableToDownloadUpdate];
		}
        
        [task.standardOutput fileHandleForReading].readabilityHandler = nil;
    }];
    
    [dittoTask launch];
}

- (void)validateDownload
{
    /// Check which type of update we performed
    if([fileOriginPath isEqualToString:kMacScanComboUpdateURL]){
        NSURL *magicFileURL = [directoryURL URLByAppendingPathComponent:@"lmdb.mgc"];
        NSURL *defsFileURL = [directoryURL URLByAppendingPathComponent:@"mddb"];
        NSURL *blocklistFileURL = [directoryURL URLByAppendingPathComponent:@"tcbdb"];
        if([self validateFileAtPath:magicFileURL] && [self moveFileAtPath:[magicFileURL path] toPath:kMacScanMagicLocation] && [self validateFileAtPath:defsFileURL] && [self moveFileAtPath:[defsFileURL path] toPath:kMacScanDefinitionsLocation] && [self validateFileAtPath:blocklistFileURL] && [self moveFileAtPath:[blocklistFileURL path] toPath:kMacScanBlocklistLocation]){
            LogController *logController = [LogController sharedInstance];
            [logController logMessageWithType:LogMessageTypeInstalledUpdate andInfo:@{@"updateType" : [NSNumber numberWithInt:LogInfoUpdateTypeCombo]}];
            
            if([[NSUserDefaults standardUserDefaults] boolForKey:@"enableUpdatesInstalledNotification"]){
                NSUserNotification *notification = [[NSUserNotification alloc] init];
                [notification setTitle:@"Update Installed"];
                [notification setInformativeText:@"Updated malware definitions and tracking cookie blocklist"];
                [notification setSoundName:nil]; //set nil for no sound
                [[NSUserNotificationCenter defaultUserNotificationCenter] deliverNotification:notification];
            }
            
            [defsDelegate didFinishDownloadingUpdate];
        }
        else {
            [defsDelegate unableToDownloadUpdate];
        }
    }
    else if([fileOriginPath isEqualToString:kMacScanDefinitionsUpdateURL]){
        NSURL *magicFileURL = [directoryURL URLByAppendingPathComponent:@"lmdb.mgc"];
        NSURL *defsFileURL = [directoryURL URLByAppendingPathComponent:@"mddb"];
        if([self validateFileAtPath:magicFileURL] && [self moveFileAtPath:[magicFileURL path] toPath:kMacScanMagicLocation] && [self validateFileAtPath:defsFileURL] && [self moveFileAtPath:[defsFileURL path] toPath:kMacScanDefinitionsLocation]){
            LogController *logController = [LogController sharedInstance];
            [logController logMessageWithType:LogMessageTypeInstalledUpdate andInfo:@{@"updateType" : [NSNumber numberWithInt:LogInfoUpdateTypeDefinitions]}];
            
            if([[NSUserDefaults standardUserDefaults] boolForKey:@"enableUpdatesInstalledNotification"]){
                NSUserNotification *notification = [[NSUserNotification alloc] init];
                [notification setTitle:@"Update Installed"];
                [notification setInformativeText:@"Updated malware definitions"];
                [notification setSoundName:nil]; //set nil for no sound
                [[NSUserNotificationCenter defaultUserNotificationCenter] deliverNotification:notification];
            }
            
            [defsDelegate didFinishDownloadingUpdate];
        }
        else {
            [defsDelegate unableToDownloadUpdate];
        }
    }
    else if([fileOriginPath isEqualToString:kMacScanBlocklistUpdateURL]){
        NSURL *blocklistFileURL = [directoryURL URLByAppendingPathComponent:@"tcbdb"];
        if([self validateFileAtPath:blocklistFileURL] && [self moveFileAtPath:[blocklistFileURL path] toPath:kMacScanBlocklistLocation]){
            LogController *logController = [LogController sharedInstance];
            [logController logMessageWithType:LogMessageTypeInstalledUpdate andInfo:@{@"updateType" : [NSNumber numberWithInt:LogInfoUpdateTypeBlocklist]}];
            
            if([[NSUserDefaults standardUserDefaults] boolForKey:@"enableUpdatesInstalledNotification"]){
                NSUserNotification *notification = [[NSUserNotification alloc] init];
                [notification setTitle:@"Update Installed"];
                [notification setInformativeText:@"Updated tracking cookie blocklist"];
                [notification setSoundName:nil]; //set nil for no sound
                [[NSUserNotificationCenter defaultUserNotificationCenter] deliverNotification:notification];
            }
            
            [defsDelegate didFinishDownloadingUpdate];
        }
        else {
            [defsDelegate unableToDownloadUpdate];
        }
    }
    else {
        //no file origin! we should never reach this
        [defsDelegate unableToDownloadUpdate];
    }
    
    //nil out defsDelegate here?
    
    ///Cleanup temporary items
    [self cleanupTemporaryItems];   //do we need to do anything else for cleanup here?
}

- (BOOL)validateFileAtPath:(NSURL *)path
{
    NSNumber *isFile = nil;
    NSError *error = nil;
    if ([path getResourceValue:&isFile forKey:NSURLIsRegularFileKey error:&error] && [isFile boolValue])
    {
        //check the file to make sure we signed it
        SecStaticCodeRef staticCode = NULL;
        SecStaticCodeCreateWithPath((__bridge CFURLRef)path, kSecCSDefaultFlags, &staticCode);
        
        if (staticCode)
        {
            SecRequirementRef    requirement;
            OSStatus             stErr;
            
            //   "certificate leaf = H\"057DD9236C5B525A8B30D4A9903EDF6DB2F6C72D\""    //old requirement string, disabled 5-18-17
            stErr = SecRequirementCreateWithString( CFSTR( "certificate leaf[subject.OU] = \"76W2LW5UNP\"" ), kSecCSDefaultFlags, &requirement); //new requirement string, added 5-18-17    //to do: do we want to add anchor trusted to the requirement?
            
            OSStatus signatureCheckResult = SecStaticCodeCheckValidityWithErrors(staticCode, kSecCSDefaultFlags, requirement, NULL);
            CFRelease(staticCode);
            
            if(signatureCheckResult == errSecSuccess){
                return YES;
            }
            else {
                LogController *logController = [LogController sharedInstance];
                [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"SecStaticCodeCheckValidityWithErrors = %d", signatureCheckResult]}];
            }
        }
    }
    else {
        if(error){
            LogController *logController = [LogController sharedInstance];
            [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"Unable to get file info: %@", error]}];
        }
        else {
            LogController *logController = [LogController sharedInstance];
            [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : @"Incorrect file type"}];
        }
    }
    
    return NO;
}

- (BOOL)moveFileAtPath:(NSString *)filePath toPath:(NSString *)newPath
{
    NSFileManager *fileManager = [NSFileManager defaultManager];
    if([fileManager fileExistsAtPath:newPath]){
        NSError *removeFileError = nil;
        if([fileManager removeItemAtPath:newPath error:&removeFileError]){
            NSError *moveFileError = nil;
            if([fileManager moveItemAtPath:filePath toPath:newPath error:&moveFileError]){
                return YES;
            }
            else {
                LogController *logController = [LogController sharedInstance];
                [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"File move failed: %@", moveFileError]}];
                return NO;
            }
        }
        else {
            LogController *logController = [LogController sharedInstance];
            [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"File remove failed: %@", removeFileError]}];
            return NO;
        }
    }
    else {
        NSArray *paths = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
        NSString *applicationSupportDirectory = [paths firstObject];
        NSURL *appSupportDirectoryURL = [delegate applicationSupportDirectory];
        if(appSupportDirectoryURL != nil){
            NSError *moveFileError = nil;
            if([fileManager moveItemAtPath:filePath toPath:newPath error:&moveFileError]){
                return YES;
            }
            else {
                LogController *logController = [LogController sharedInstance];
                [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"File move failed: %@", moveFileError]}];
                return NO;
            }
        }
        else {
            LogController *logController = [LogController sharedInstance];
            [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : @"Directory creation failed"}];
            return NO;
        }
    }
    
    return NO;
}

- (void)cleanupTemporaryItems
{
    NSError *error = nil;
    if(![[NSFileManager defaultManager] removeItemAtURL:directoryURL error:&error]){
        LogController *logController = [LogController sharedInstance];
        [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"Temporary file removal failed: %@", error]}];
    }
}

@end
