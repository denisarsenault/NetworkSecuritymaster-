//
//  LogController.m
//  MacScan
//
//  Created by Programmer on 7/9/14.
//  Copyright (c) 2014 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import "LogController.h"

#include <asl.h>

#include <fcntl.h>  //added 11-14-14
#include <stdio.h>  //added 11-14-14
#include <stdlib.h> //added 11-14-14
#include <unistd.h> //added 11-14-14

#include <sys/types.h>  //added 4-9-15 for setting correct file permissions for monthly log files
#include <sys/stat.h>   //added 4-9-15 for setting correct file permissions for monthly log files

#import "CleaningStatusTextTransformer.h" //added 7-29-14 for ICC item status
#import "ErrorCodeTextTransformer.h" //added 10-24-14 for getting the human-readable string from our error codes

//defines added 6-5-19 for deprecated asl call workaround
#define EVAL_ACTIVE       0x00010000
#define EVAL_SEND_ASL     0x00020000

@implementation LogController {
    LogInfoScanType _scanType;
    LogInfoUpdateType _updateType;
    ErrorCodeTextTransformer *errorCodeTextTransformer;
    
    NSString *logDirectoryPath; //added 11-14-14
}

- (id)init
{
    self = [super init];
    if (self != nil) {
        //do our initialization here
        errorCodeTextTransformer = [[ErrorCodeTextTransformer alloc] init];
        [NSValueTransformer setValueTransformer:errorCodeTextTransformer forName:@"ErrorCodeTextTransformer"];
        logDirectoryPath = nil; //set to @"" instead?
    }
    return self;
}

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

- (void)setLogDirectoryPath:(NSString *)logDirPath
{
    logDirectoryPath = [NSString stringWithString:logDirPath];
}

- (void)logMessageWithType:(LogMessageType)messageType andInfo:(NSDictionary *)infoDict
{
    NSMutableString *logMessageString = [[NSMutableString alloc] initWithString:@""];
    
    switch (messageType) {
        case LogMessageTypeStartedScan:{
            [logMessageString appendFormat:@"Started%@", ([[infoDict objectForKey:@"scheduled"] boolValue] ? @" scheduled " : @" ")];
            
            _scanType = [[infoDict objectForKey:@"scanType"] intValue];
            switch (_scanType) {
                case LogInfoScanTypeQuick:{
                    [logMessageString appendString:@"Quick Scan"];
                    break;
                }
                case LogInfoScanTypeFull:{
                    [logMessageString appendString:@"Full Scan"];
                    break;
                }
                case LogInfoScanTypeSmart:{
                    [logMessageString appendString:@"Smart Scan"];
                    break;
                }
                case LogInfoScanTypeCookie:{
                    [logMessageString appendString:@"Cookie Scan"];
                    break;
                }
                case LogInfoScanTypeCustom:{
                    [logMessageString appendFormat:@"Custom Scan on: %@", [[infoDict objectForKey:@"scanPaths"] componentsJoinedByString:@", "]];
                    break;
                }
            }
            break;
        }
            
        case LogMessageTypeSkippedItem:{
            [logMessageString appendFormat:@"Skipping %@ (you can change this setting in the MacScan Preferences)", [infoDict objectForKey:@"itemPath"]];
            break;
        }
            
        case LogMessageTypeCanceledScan:{
            [logMessageString appendString:@"Canceled scan"];
            break;
        }
            
        case LogMessageTypeMalwareDetected:{
            [logMessageString appendFormat:@"Malware detected at %@", [infoDict objectForKey:@"malwarePath"]];
            break;
        }
            
        case LogMessageTypeFinishedScan:{
            [logMessageString appendString:@"Scan complete. Scan Results:\n"];
            [logMessageString appendFormat:@"Files scanned: %lli\n", [[infoDict objectForKey:@"fileCount"] longLongValue]];
            [logMessageString appendFormat:@"Folders scanned: %lli\n", [[infoDict objectForKey:@"folderCount"] longLongValue]];
            [logMessageString appendFormat:@"Cookies scanned: %lli\n", [[infoDict objectForKey:@"cookieCount"] longLongValue]];
            [logMessageString appendFormat:@"Malware detected: %lli\n", [[infoDict objectForKey:@"malwareCount"] longLongValue]];
            [logMessageString appendFormat:@"Tracking cookies detected: %lli\n", [[infoDict objectForKey:@"trackingCookieCount"] longLongValue]];
            [logMessageString appendFormat:@"Flash tracking cookies detected: %lli", [[infoDict objectForKey:@"flashCookieCount"] longLongValue]];
            break;
        }
            
        case LogMessageTypeFinishedCookieScan:{
            [logMessageString appendString:@"Scan complete. Scan Results:\n"];
            [logMessageString appendFormat:@"Cookies scanned: %lli\n", [[infoDict objectForKey:@"cookieCount"] longLongValue]];
            [logMessageString appendFormat:@"Tracking cookies detected: %lli\n", [[infoDict objectForKey:@"trackingCookieCount"] longLongValue]];
            [logMessageString appendFormat:@"Flash tracking cookies detected: %lli", [[infoDict objectForKey:@"flashCookieCount"] longLongValue]];
            break;
        }
            
        case LogMessageTypeCheckingForUpdates:{
            [logMessageString appendString:@"Checking for updates"];
            break;
        }
      
        case LogMessageTypeInstalledUpdate:{
            [logMessageString appendString:@"Updated "];
            _updateType = [[infoDict objectForKey:@"updateType"] intValue];
            switch (_updateType) {
                case LogInfoUpdateTypeCombo:{
                    [logMessageString appendString:@"malware definitions and tracking cookie blocklist"];
                    break;
                }
                case LogInfoUpdateTypeDefinitions:{
                    [logMessageString appendString:@"malware definitions"];
                    break;
                }
                case LogInfoUpdateTypeBlocklist:{
                    [logMessageString appendString:@"tracking cookie blocklist"];
                    break;
                }
                case LogInfoUpdateTypeApp:{
                    [logMessageString appendString:@"MacScan"];
                    break;
                }
                case LogInfoUpdateTypeAgent:{
                    [logMessageString appendString:@"MacScan agent"];
                    break;
                }
                case LogInfoUpdateTypeEngine:{
                    [logMessageString appendString:@"malware scan engine"]; //changed from "Malware engine" to "malware scan engine" on 6-7-17
                    break;
                }
            }
        //    logMessageString = [logMessageString stringByAppendingFormat:@"updated to version: %@", [infoDict objectForKey:@"versionNumber"]];
            
            break;
        }
            
        case LogMessageTypeCleanedCookies:{
            [logMessageString appendFormat:@"Automatic cookie cleaning: Cleaned %lu cookies from %@", [[infoDict objectForKey:@"cookieCount"] unsignedLongValue], [infoDict objectForKey:@"browser"]];
            break;
        }
            
        case LogMessageTypeCleanedWebFiles:{
            for(NSDictionary *browserDict in [infoDict objectForKey:@"browsers"]){
                [logMessageString appendFormat:@"Cleaned %@ web files: %@", [browserDict objectForKey:@"browserName"], [[browserDict objectForKey:@"browserFiles"] componentsJoinedByString:@", "]];
            }
            break;
        }
            
        case LogMessageTypeStartedICCFullScan:{
            [logMessageString appendString:@"Started Internet Clutter Cleanup Full Scan"];
            break;
        }
            
        case LogMessageTypeStartedICCCustomScan:{
            [logMessageString appendString:@"Started Internet Clutter Cleanup Custom Scan"];
            break;
        }
            
        case LogMessageTypeFinishedICCScan:{
            if([[infoDict objectForKey:@"itemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@"Scan complete, detected %lli item%@ taking up %@ of disk space", [[infoDict objectForKey:@"itemCount"] longLongValue], ([[infoDict objectForKey:@"itemCount"] longLongValue] == 1 ? @"" : @"s"), [infoDict objectForKey:@"itemSize"]];
            }
            else {
                [logMessageString appendString:@"Scan complete, no privacy threats were detected"];
            }
            break;
        }
            
        case LogMessageTypeStartedICCCleaning:{
            [logMessageString appendString:@"Started cleaning items"];
            break;
        }
            
        case LogMessageTypeFinishedICCCleaning:{
            CleaningStatusTextTransformer *statusTextTransformer = [[CleaningStatusTextTransformer alloc] init];
            [NSValueTransformer setValueTransformer:statusTextTransformer forName:@"CleaningStatusTextTransformer"];
            
            [logMessageString appendString:@"Finished cleaning items"];
            for(NSDictionary *itemDict in [infoDict objectForKey:@"cleaningItems"]){
                [logMessageString appendFormat:@"\n\t\t     %@: %@", [itemDict objectForKey:@"itemName"], [statusTextTransformer transformedValue:[itemDict objectForKey:@"itemStatus"]]]; //using \t for tabs
            }
            break;
        }
            
        case LogMessageTypeICCCleaningComplete:{
            [logMessageString appendFormat:@"Cleaning complete (cleaned %lli item%@, ", [[infoDict objectForKey:@"cleanedItemCount"] longLongValue], ([[infoDict objectForKey:@"cleanedItemCount"] longLongValue] == 1 ? @"" : @"s")];
            if([[infoDict objectForKey:@"skippedItemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@"skipped %lli item%@, ", [[infoDict objectForKey:@"skippedItemCount"] longLongValue], ([[infoDict objectForKey:@"skippedItemCount"] longLongValue] == 1 ? @"" : @"s")];
            }
            if([[infoDict objectForKey:@"errorItemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@"could not clean %lli item%@, ", [[infoDict objectForKey:@"errorItemCount"] longLongValue], ([[infoDict objectForKey:@"errorItemCount"] longLongValue] == 1 ? @"" : @"s")];
            }
            [logMessageString appendFormat:@"reclaimed %@ of disk space)", [infoDict objectForKey:@"cleanedItemSize"]];    //handle case where nothing was cleaned?
            break;
        }
            
        case LogMessageTypeStartedMalwareCleaning:{
            [logMessageString appendString:@"Started cleaning items"];
            break;
        }
            
        case LogMessageTypeStartedIsolatingMalware:{
            [logMessageString appendFormat:@"Isolating malware at: %@", [infoDict objectForKey:@"malwarePath"]];
            break;
        }
            
        case LogMessageTypeStartedTrackingCookieCleaning:{
            [logMessageString appendString:@"Cleaning tracking cookies"];
            break;
        }
            
        case LogMessageTypeStartedFlashTrackingCookieCleaning:{
            [logMessageString appendString:@"Cleaning flash tracking cookies"];
            break;
        }
            
        case LogMessageTypeFinishedIsolatingMalware:{
            CleaningStatusTextTransformer *statusTextTransformer = [[CleaningStatusTextTransformer alloc] init];
            [NSValueTransformer setValueTransformer:statusTextTransformer forName:@"CleaningStatusTextTransformer"];
            
            [logMessageString appendString:@"Finished isolating malware"];
            for(NSDictionary *itemDict in [infoDict objectForKey:@"malwareItems"]){
                [logMessageString appendFormat:@"\n%@: %@ (%@)", [statusTextTransformer transformedValue:[itemDict objectForKey:@"itemStatus"]], [itemDict objectForKey:@"itemName"], [itemDict objectForKey:@"itemPath"]];
            }
            break;
        }
            
        case LogMessageTypeFinishedTrackingCookieCleaning:{
            [logMessageString appendString:@"Finished cleaning tracking cookies"];
            [logMessageString appendFormat:@"\n\t\t     Cleaned %lli tracking cookie%@", [[infoDict objectForKey:@"cleanedItemCount"] longLongValue], ([[infoDict objectForKey:@"cleanedItemCount"] longLongValue] == 1 ? @"" : @"s")];
            if([[infoDict objectForKey:@"skippedItemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@"\n\t\t     Skipped cleaning for %lli tracking cookie%@", [[infoDict objectForKey:@"skippedItemCount"] longLongValue], ([[infoDict objectForKey:@"skippedItemCount"] longLongValue] == 1 ? @"" : @"s")];
            }
            if([[infoDict objectForKey:@"errorItemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@"\n\t\t     Could not clean %lli tracking cookie%@", [[infoDict objectForKey:@"errorItemCount"] longLongValue], ([[infoDict objectForKey:@"errorItemCount"] longLongValue] == 1 ? @"" : @"s")];
            }
            break;
        }
            
        case LogMessageTypeFinishedFlashTrackingCookieCleaning:{
            [logMessageString appendString:@"Finished cleaning flash tracking cookies"];
            [logMessageString appendFormat:@"\n\t\t     Cleaned %lli flash tracking cookie%@", [[infoDict objectForKey:@"cleanedItemCount"] longLongValue], ([[infoDict objectForKey:@"cleanedItemCount"] longLongValue] == 1 ? @"" : @"s")];
            if([[infoDict objectForKey:@"skippedItemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@"\n\t\t     Skipped cleaning for %lli flash tracking cookie%@", [[infoDict objectForKey:@"skippedItemCount"] longLongValue], ([[infoDict objectForKey:@"skippedItemCount"] longLongValue] == 1 ? @"" : @"s")];
            }
            if([[infoDict objectForKey:@"errorItemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@"\n\t\t     Could not clean %lli flash tracking cookie%@", [[infoDict objectForKey:@"errorItemCount"] longLongValue], ([[infoDict objectForKey:@"errorItemCount"] longLongValue] == 1 ? @"" : @"s")];
            }
            break;
        }
            
        case LogMessageTypeMalwareCleaningComplete:{
            [logMessageString appendFormat:@"Cleaning complete (cleaned %lli item%@", [[infoDict objectForKey:@"cleanedItemCount"] longLongValue], ([[infoDict objectForKey:@"cleanedItemCount"] longLongValue] == 1 ? @"" : @"s")];
            if([[infoDict objectForKey:@"skippedItemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@", skipped %lli item%@", [[infoDict objectForKey:@"skippedItemCount"] longLongValue], ([[infoDict objectForKey:@"skippedItemCount"] longLongValue] == 1 ? @"" : @"s")];
            }
            if([[infoDict objectForKey:@"errorItemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@", could not clean %lli item%@", [[infoDict objectForKey:@"errorItemCount"] longLongValue], ([[infoDict objectForKey:@"errorItemCount"] longLongValue] == 1 ? @"" : @"s")];
            }
            [logMessageString appendString:@")"];
            break;
        }
            
        case LogMessageTypeStartedQuarantineCleaning:{
            [logMessageString appendString:@"Started removing items"];
            break;
        }
            
        case LogMessageTypeFinishedQuarantineCleaning:{
            CleaningStatusTextTransformer *statusTextTransformer = [[CleaningStatusTextTransformer alloc] init];
            [NSValueTransformer setValueTransformer:statusTextTransformer forName:@"CleaningStatusTextTransformer"];
            
            [logMessageString appendString:@"Finished removing items"];
            for(NSDictionary *itemDict in [infoDict objectForKey:@"removedItems"]){
                [logMessageString appendFormat:@"\n\t\t     %@ %@ (originally quarantined on %@)", [statusTextTransformer transformedValue:[itemDict objectForKey:@"quarantineItemStatus"]], [itemDict objectForKey:@"quarantineItemName"], [itemDict objectForKey:@"quarantineItemDate"]];
            }
            break;
        }
            
        case LogMessageTypeQuarantineCleaningComplete:{
            [logMessageString appendFormat:@"Removal complete (removed %lli item%@", [[infoDict objectForKey:@"removedItemCount"] longLongValue], ([[infoDict objectForKey:@"removedItemCount"] longLongValue] == 1 ? @"" : @"s")];
            if([[infoDict objectForKey:@"skippedItemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@", skipped %lli item%@", [[infoDict objectForKey:@"skippedItemCount"] longLongValue], ([[infoDict objectForKey:@"skippedItemCount"] longLongValue] == 1 ? @"" : @"s")];
            }
            if([[infoDict objectForKey:@"errorItemCount"] longLongValue] > 0){
                [logMessageString appendFormat:@", could not remove %lli item%@", [[infoDict objectForKey:@"errorItemCount"] longLongValue], ([[infoDict objectForKey:@"errorItemCount"] longLongValue] == 1 ? @"" : @"s")];
            }
            [logMessageString appendString:@")"];
            break;
        }
            
        case LogMessageTypeCreatingMalwareQuarantine:{
            [logMessageString appendString:@"Creating malware quarantine"];
            break;
        }
            
        case LogMessageTypeShuttingDown:{
            [logMessageString appendString:@"Shutting down"];
            break;
        }
            
        case LogMessageTypeStartedQuarantineMaintenance:{
            [logMessageString appendString:@"Started quarantine maintenance"];
            break;
        }
            
        case LogMessageTypeStartedQuarantineMaintenanceCleaning:{
            [logMessageString appendFormat:@"Removing quarantined items older than %i days...", [[infoDict objectForKey:@"expirationTime"] intValue]];
            break;
        }
            
        case LogMessageTypeQuarantineMaintenanceComplete:{
            [logMessageString appendString:@"Quarantine maintenance complete"];
            break;
        }
            
        case LogMessageTypePurgedQuarantine:{
            [logMessageString appendString:@"Malware quarantine was purged"];
            break;
        }
            
        case LogMessageTypeStartedBrowserSettingsCheck:{
            [logMessageString appendString:@"Started checking browser settings"];
            break;
        }
            
        case LogMessageTypeUpdatedBrowserSettings:{
            [logMessageString appendFormat:@"Updated %@ browser settings", [infoDict objectForKey:@"browserName"]];
            break;
        }
            
        case LogMessageTypeFinishedBrowserSettingsCheck:{
            [logMessageString appendString:@"Finished checking browser settings"];
            break;
        }
            
        case LogMessageTypeDetectedCookies:{
            [logMessageString appendFormat:@"Automatic cookie cleaning: Detected %lu cookies for %@", [[infoDict objectForKey:@"cookieCount"] unsignedLongValue], [infoDict objectForKey:@"browser"]];
            break;
        }
    }
    
    [self logMessage:logMessageString withLevel:ASL_LEVEL_NOTICE];
}

//new logErrorWithType code added 10-24-14
- (void)logErrorWithType:(LogErrorType)errorType andInfo:(NSDictionary *)infoDict
{
    NSMutableString *logMessageString = [[NSMutableString alloc] initWithString:@"Error: "];
    
    [logMessageString appendFormat:@"%@", [errorCodeTextTransformer transformedValue:[NSNumber numberWithInt:errorType]]];
    
    //for optional extra error information
    if(infoDict != nil){
        [logMessageString appendFormat:@" (%@)", [infoDict objectForKey:@"errorExtraInfo"]];
    }
    
    [self logMessage:logMessageString withLevel:ASL_LEVEL_ERR];
}

//new logMessage code added 11-14-14
- (void)logMessage:(NSString *)message withLevel:(int)logLevel
// Generic Apple System Logger functionality
// logLevel will either be ASL_LEVEL_NOTICE or ASL_LEVEL_ERR
{
    uint32_t eval = EVAL_ACTIVE | EVAL_SEND_ASL | logLevel; //added 6-5-19 for deprecated asl call workaround
    
    uint32_t evalErr = EVAL_ACTIVE | EVAL_SEND_ASL | ASL_LEVEL_ERR; //added 6-5-19 for deprecated asl call workaround
    
    aslclient client = asl_open("MacScan", "com.Hawksnest Softrware LLC.MacScan", 0); //sender will be process name by default if the key is left blank   //FIXME: do we want to change the facility name here to com.Hawksnest Softrware LLC.MacScan3? if so, change it in the log viewer code as well
    
    if(logDirectoryPath != nil){
        //get the current date stamp
        NSDateFormatter *dateFormatter = [[NSDateFormatter alloc] init];
        [dateFormatter setTimeStyle:NSDateFormatterNoStyle];
        [dateFormatter setDateFormat:@"yyyy-MM"];
        
        NSLocale *usLocale = [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];    //originally en_US
        [dateFormatter setLocale:usLocale];
        
        NSDate *today = [NSDate date];
        NSString *dateString = [@"MacScan-" stringByAppendingString:[dateFormatter stringFromDate:today]];
        NSString *logFilePathString = [logDirectoryPath stringByAppendingPathComponent:dateString];
        logFilePathString = [logFilePathString stringByAppendingPathExtension:@"log"];
        
        int logFile = open([logFilePathString UTF8String], O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0660);   //used to be 0600 for permissions, but changed to 0660 on 4-9-15 to avoid a rare bug where ms3 couldn't load the log file if the file was created by the scan daemon with the owner as root
        if (logFile == -1) {
            
            //old code disabled 6-5-19
        //    asl_log(client, NULL, ASL_LEVEL_ERR, "can't open log file: %m");    //log an error message that we couldn't write to the external log file
        //    asl_log(client, NULL, logLevel, "%s", [message UTF8String]);    //go ahead and log the original message
            
            //new code added 6-5-19
            //Check OS X Version
            //if we're running 10.12 or higher we need to use the workaround call for asl_log
            if([[NSProcessInfo processInfo] respondsToSelector:@selector(operatingSystemVersion)]){
                NSOperatingSystemVersion version = [[NSProcessInfo processInfo] operatingSystemVersion];
                if(version.majorVersion == 10 && version.minorVersion >= 12){
                    //use the private asl log call on systems where asl_log is deprecated
                    _asl_lib_log(client, evalErr, NULL, "can't open log file: %m");  // log an error message that we couldn't write to the external log file
                    
                    _asl_lib_log(client, eval, NULL, "%s", [message UTF8String]);   //go ahead and log the original message
                }
                else {
                    //fall back to the old way of logging on OS X 10.11 and lower
                    asl_log(client, NULL, ASL_LEVEL_ERR, "can't open log file: %m");    //log an error message that we couldn't write to the external log file
                    asl_log(client, NULL, logLevel, "%s", [message UTF8String]);    //go ahead and log the original message
                }
            }
            else {
                asl_log(client, NULL, ASL_LEVEL_ERR, "can't open log file: %m");    //log an error message that we couldn't write to the external log file
                asl_log(client, NULL, logLevel, "%s", [message UTF8String]);    //go ahead and log the original message
            }
            //end new code added 6-5-19
            
            
            asl_close(client);
        }
        else {
            fchmod(logFile, 0660);  //added 4-9-15 to set correct file permissions for monthly log files, since open(2) with O_CREAT will set permissions based off the umask instead of just what we specified
            asl_add_log_file(client, logFile);
        //    asl_log(client, NULL, logLevel, "%s", [message UTF8String]); //old code disabled 6-5-19
            //new code added 6-5-19
            //Check OS X Version
            //if we're running 10.12 or higher we need to use the workaround call for asl_log
            if([[NSProcessInfo processInfo] respondsToSelector:@selector(operatingSystemVersion)]){
                NSOperatingSystemVersion version = [[NSProcessInfo processInfo] operatingSystemVersion];
                if(version.majorVersion == 10 && version.minorVersion >= 12){
                    //use the private asl log call on systems where asl_log is deprecated
                    _asl_lib_log(client, eval, NULL, "%s", [message UTF8String]);
                }
                else {
                    asl_log(client, NULL, logLevel, "%s", [message UTF8String]);    //fall back to the old way of logging on OS X 10.11 and lower
                }
            }
            else {
                asl_log(client, NULL, logLevel, "%s", [message UTF8String]);
            }
            //end new code added 6-5-19
            
            //clean up
            asl_remove_log_file(client, logFile);
            close(logFile);
            asl_close(client);
        }
    }
    else {
        //the app log directory path is nil, so just write the log message to the normal ASL database
   //     asl_log(client, NULL, logLevel, "%s", [message UTF8String]); //old code disabled 6-5-19
        //new code added 6-5-19
        //Check OS X Version
        //if we're running 10.12 or higher we need to use the workaround call for asl_log
        if([[NSProcessInfo processInfo] respondsToSelector:@selector(operatingSystemVersion)]){
            NSOperatingSystemVersion version = [[NSProcessInfo processInfo] operatingSystemVersion];
            if(version.majorVersion == 10 && version.minorVersion >= 12){
                //use the private asl log call on systems where asl_log is deprecated
                _asl_lib_log(client, eval, NULL, "%s", [message UTF8String]);
            }
            else {
                asl_log(client, NULL, logLevel, "%s", [message UTF8String]);    //fall back to the old way of logging on OS X 10.11 and lower
            }
        }
        else {
            asl_log(client, NULL, logLevel, "%s", [message UTF8String]);
        }
        //end new code added 6-5-19
        
        //clean up
        asl_close(client);
    }
}

@end
