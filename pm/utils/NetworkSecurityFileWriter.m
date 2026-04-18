//  NetworkSecurityFileWriter.m
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//
 
#include <asl.h>

#include <fcntl.h>  //added 11-14-14
#include <stdio.h>  //added 11-14-14
#include <stdlib.h> //added 11-14-14
#include <unistd.h> //added 11-14-14

#include <sys/types.h>  //added 4-9-15 for setting correct file permissions for monthly log files
#include <sys/stat.h>   //added 4-9-15 for setting correct file permissions for monthly log files

#import "pm/controllers/NetworkSecurityAppController.h"
#import "pm/auth/NetworkSecurityAuthorization.h"
#import "pm/NetworkSecurityConstants.h"
#import "pm/utils/NetworkSecurityFileWriter.h"
#import "pm/models/NetworkSecurityHostEntry.h"
#import "pm/utils/definitionsController.h"
#import "QHex.h"

IBOutlet SFAuthorizationView *authorizationView;
NetworkSecurityAuthorization *authorization;

@implementation NetworkSecurityFileWriter

#pragma mark - Backup Hostfile

+ (void) backupHostsFileWithExtension:(NSString *)extension {
    NSFileManager *fileManager = [NSFileManager defaultManager];
    
    NSString *folder = @"~/Library/Application Support/hosts";
    //    NSString *machineHostFile = @"~/etc/hosts";
    //    NSString *userHostfile = @"~/private/etc/hosts";
    folder = [folder stringByExpandingTildeInPath];
    
    if ([fileManager fileExistsAtPath: folder] == NO)
    {
        [fileManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:nil];
    }
    
    /// initialize authorization settings
    authorization = [[NetworkSecurityAuthorization alloc] initWithauthorizationView:authorizationView];
    authorizationView.delegate = self;
    
    /// We do not really change the value here, but we inform that it has changed
    /// (actual value is from SFAuthorizationViewUnlockedState)
    [self willChangeValueForKey:@"authenticated"];
    [self didChangeValueForKey:@"authenticated"];
    
    NSError *error = 0;
    NSString *fileName = [NSString stringWithFormat:@"hosts.%@", extension];
    folder = [folder stringByAppendingPathComponent: fileName];
    NSLog(@"copying %@ to %@", @NSHostFileLocation, folder);
    
    if ([fileManager fileExistsAtPath:folder]) {
        NSString *backupPath = [folder stringByAppendingPathExtension:@"bck"];
        [fileManager moveItemAtPath:folder toPath:backupPath error:&error];
        [fileManager copyItemAtPath:@NSHostFileLocation toPath:folder error:&error];
        [fileManager removeItemAtPath:backupPath error:&error];
    } else {
        /// Backup file
        [fileManager copyItemAtPath:@NSHostFileLocation toPath:folder error:&error];
    }
    
    /// If an error has occured backing up host file, it must not exist, create a new one.
    if ( !(error == 0) ){
        if (![self createDefaultHostsFile]){
            NSLog(@"An error occurred %@", error);
        } else {
            NSLog(@"Host file created");
            NSLog(@"Backup of host file complete %@ to %@", @NSHostFileLocation, folder);
        }
    }
    
}

#pragma mark - Authorization request

- (id)initWithAuthorization:(NetworkSecurityAuthorization *) aNauthorization {
    self = [super init];
    if (self) {
        authorization = aNauthorization;
        [authorization retain];
    }
    return self;
}

#pragma mark Get MacScan Blocklist entries and append to hostEntries

- (void) getBlockListEntries:(NSArray *)hostEntries {
    
    /// Remove any domains that are already in our official tracking cookie blocklist
    DefinitionsController *definitionsController = [[DefinitionsController alloc] init];    /// Do we want this to be a shared instance instead?
    
    /// Used for original domain file
    NSDictionary *blocklistDict = [definitionsController blocklistDictionary];
    
    /// Ask for new dictionary
    
    /// Extract the Blacklist values
    if(blocklistDict != nil){
        NSArray *blocklistedDomainArray = [blocklistDict valueForKeyPath:@"domains.Block"];   /// Need to keep this as "Blacklisted" until we can update the malware defs generator to increment the minimum version requirement so we don't break things for existing users
        NSMutableOrderedSet *blocklistedDomainSet = [[NSMutableOrderedSet alloc] init];
        [blocklistedDomainSet addObjectsFromArray:blocklistedDomainArray];
        for(NSString *domainString in blocklistedDomainArray){
            NSString *secondaryDomainString = [NSString stringWithFormat:@".%@", domainString];
            [blocklistedDomainSet addObject:secondaryDomainString];
        }

        /// If we sort the domain array when generating the tracking cookie blocklist (before uploading to the server), we might not need to sort it here, which could save some time
        [blocklistedDomainSet sortUsingComparator:^(id obj1, id obj2){
            return [obj1 caseInsensitiveCompare:obj2];
        }];
        
        /// Blodllist is sorted at this point, we need to construct the completed array of values
    }
    
}

- (void) getPListEntries:(NSArray *)hostEntries {
    
    /// Remove any domains that are already in our official tracking cookie blocklist
    DefinitionsController *definitionsController = [[DefinitionsController alloc] init];    /// Do we want this to be a shared instance instead?
    
    /// Used for original domain file
    NSDictionary *blocklistDict = [definitionsController blocklistDictionary];
    
    /// Ask for new dictionary
    
    /// Extract the Blacklist values
    if(blocklistDict != nil){
        NSArray *blocklistedDomainArray = [blocklistDict valueForKeyPath:@"domains.Block"];   /// Need to keep this as "Blacklisted" until we can update the malware defs generator to increment the minimum version requirement so we don't break things for existing users
        NSMutableOrderedSet *blocklistedDomainSet = [[NSMutableOrderedSet alloc] init];
        [blocklistedDomainSet addObjectsFromArray:blocklistedDomainArray];
        for(NSString *domainString in blocklistedDomainArray){
            NSString *secondaryDomainString = [NSString stringWithFormat:@".%@", domainString];
            [blocklistedDomainSet addObject:secondaryDomainString];
        }

        /// If we sort the domain array when generating the tracking cookie blocklist (before uploading to the server), we might not need to sort it here, which could save some time
        [blocklistedDomainSet sortUsingComparator:^(id obj1, id obj2){
            return [obj1 caseInsensitiveCompare:obj2];
        }];
        
        /// Blodllist is sorted at this point, we need to construct the completed array of values
    }
    
}

/////////////////////////////////
//- (void) setBlockListEntries:(NSArray *)hostEntries {
//    [[HelperComm sharedInstance] readHostsFile:^(NSString *hosts, NSError *error) {
//        NSMutableArray *lines = [[hosts componentsSeparatedByString:@"\n"] mutableCopy];
//        [Common clearAppHostRange:lines];
//        [lines addObject:[NSString stringWithUTF8String:HOSTS_APP_BEGIN]];
//        for (int i=0; i < hostEntries.count; i++) {
//            DomainTableEntry *entry = hostEntries[i];
//            if (entry.enable) {
//                [lines addObject:[NSString stringWithFormat:@"0.0.0.0\t%@", entry.domain]];
//                [lines addObject:[NSString stringWithFormat:@"0.0.0.0\twww.%@", entry.domain]];
//                [lines addObject:[NSString stringWithFormat:@"::\t%@", entry.domain]];
//                [lines addObject:[NSString stringWithFormat:@"::\twww.%@", entry.domain]];
//            }
//        }
//        [lines addObject:[NSString stringWithUTF8String:HOSTS_APP_END]];
//        dispatch_async(dispatch_get_main_queue(), ^{
//            [self saveLinesToHostsFile:lines completion:^(NSError *error) {
//                NSLog(@"[HFE] Save domains to /private/etc/hosts error = %@", error != nil ? error : @"SUCCESS");
//
//                [self updateHostsCount];
//                [[HelperComm sharedInstance] killmDNSResponder:^{
//
//                }];
//            }];
//        });
//    }];
//}
///////////////////////////////////////
#pragma mark Write Host Entries

- (void) writeHostEntries:(NSArray *)hostEntries {
    
    /// Get authorization
    [authorization obtain];
    
    /// Disable sudden terminatiion
    [[NSProcessInfo processInfo] disableSuddenTermination];
    
    /// Update private/etc/hosts
    NSPipe * stdIn = [NSPipe pipe];
    NSTask * hostsWriter = [[NSTask alloc] init];
    [hostsWriter setLaunchPath:@"/usr/libexec/authopen"];
    [hostsWriter setArguments:[NSArray arrayWithObjects:@"-w", @NSHostFileLocation, nil]];
    [hostsWriter setStandardInput:stdIn];
    NSFileHandle * stdInHandle = [stdIn fileHandleForWriting];
    
    /// Write hosts data to stdin of hostWriter, so it gets written to private/etc/hosts.
    for (NetworkSecurityHostEntry * entry in hostEntries) {
        [entry writeToFileHandle:stdInHandle];
    }
    [stdInHandle closeFile];
    
    [hostsWriter launch];
    [hostsWriter waitUntilExit];
    [hostsWriter release];
    
    /// Enable sudden termination
    [[NSProcessInfo processInfo] enableSuddenTermination];
}

/// This creates a default hostfile when it does not exists.

+ (BOOL)createDefaultHostsFile
{
    /// initialize authorization settings
    authorization = [[NetworkSecurityAuthorization alloc] initWithauthorizationView:authorizationView];
    authorizationView.delegate = self;
    
    /// We do not really change the value here, but we inform that it has changed
    /// (actual value is from SFAuthorizationViewUnlockedState)
    [self willChangeValueForKey:@"authenticated"];
    [self didChangeValueForKey:@"authenticated"];
    
    NSLog(@"createDefaultHostsFileAn error occurred");
    NSString *defaultHostsPath = @"/private/etc/hosts";
    
    NSString *defaultHostsHexString = @"23230A2320486F73742044617461626173650A230A23206C6F63616C686F7374206973207573656420746F20636F6E66696775726520746865206C6F6F706261636B20696E746572666163650A23207768656E207468652073797374656D20697320626F6F74696E672E2020446F206E6F74206368616E6765207468697320656E7472792E0A23230A3132372E302E302E31096C6F63616C686F73740A3235352E3235352E3235352E3235350962726F616463617374686F73740A3A3A31202020202020202020202020206C6F63616C686F7374200A666538303A3A31256C6F30096C6F63616C686F73740A";  /// Used for normal contents of a hosts file, in OS X 10.8 and OS X 10.9
    
    /// Get the version of OS X that we're running
    /// Built with 10.10 SDK
    if ([[NSProcessInfo processInfo] respondsToSelector:@selector(operatingSystemVersion)]) {
        NSOperatingSystemVersion version = [[NSProcessInfo processInfo] operatingSystemVersion];
        
        /// Get the version struct here
        if((version.majorVersion == 10 && version.minorVersion >= 10) || (version.majorVersion >= 11)){
            
            /// For OS X 10.10 and higher, the hosts file does not have the "fe80::1%lo0    localhost" entry
            defaultHostsHexString = @"23230A2320486F73742044617461626173650A230A23206C6F63616C686F7374206973207573656420746F20636F6E66696775726520746865206C6F6F706261636B20696E746572666163650A23207768656E207468652073797374656D20697320626F6F74696E672E2020446F206E6F74206368616E6765207468697320656E7472792E0A23230A3132372E302E302E31096C6F63616C686F73740A3235352E3235352E3235352E3235350962726F616463617374686F73740A3A3A31202020202020202020202020206C6F63616C686F7374200A";
        }
    }
    
    /// Write the default hosts file to disk
    if([self writeDataWithHexString:defaultHostsHexString toFile:defaultHostsPath makeBackup:YES withDefaultPermissions:YES]){
        if(![self didFlushDNSCache]){
            NSLog(@"copying %@ to %@", @NSHostFileLocation, defaultHostsPath);
        }
        
        /// Enable sudden termination
        [[NSProcessInfo processInfo] enableSuddenTermination];
        return YES;
    }
    else {
        NSLog(@"Failed copying %@ to %@", @NSHostFileLocation, defaultHostsPath);
    }
    
    return NO;
}

#pragma mark Write data with hex string

+ (BOOL)writeDataWithHexString:(NSString *)hexString toFile:(NSString *)filePath makeBackup:(BOOL)shouldMakeBackup withDefaultPermissions:(BOOL)shouldUseDefaultPermissions
{
    /// Get authorization
    [authorization obtain];
    
    /// Disable sudden terminatiion
    [[NSProcessInfo processInfo] disableSuddenTermination];
    
    /// Write data to file with a secure function that operates on a file descriptor as per https://developer.apple.com/library/mac/documentation/Security/Conceptual/SecureCodingGuide/Articles/RaceConditions.html#//apple_ref/doc/uid/TP40002585-SW9
    
    NSFileManager *fileManager = [NSFileManager defaultManager];
    
    /// Prepare to  write the data
    NSData *theData = [QHex dataWithHexString:hexString];
    
    if(theData != nil){
        BOOL backupFailed = NO;
        if(shouldMakeBackup){
            
            /// Get a unique backup path
            NSString *backupPath = [filePath stringByAppendingPathExtension:@"bak"];
            if([fileManager fileExistsAtPath:backupPath]){
                int uniqueNum = 0;
                NSString *uniqueName;
                do {
                    uniqueNum++;
                    uniqueName = [NSString stringWithFormat:@"%@.%d", backupPath, uniqueNum];
                } while([fileManager fileExistsAtPath:uniqueName]);
                backupPath = [NSString stringWithString:uniqueName];
            }
            
            /// Make a backup of the file
            NSError *moveFileError = nil;
            if(![fileManager moveItemAtPath:filePath toPath:backupPath error:&moveFileError]){
                
                /// if we encounter an error trying to make a backup of the file, just log the error and then go ahead and try to delete it
                NSLog(@"File copy error: %@ to %@", @NSHostFileLocation, filePath);
                /// Enable sudden termination
                [[NSProcessInfo processInfo] enableSuddenTermination];
                backupFailed = YES;
            }
        }
        
        if(!shouldMakeBackup || !backupFailed){
            
            /// Go ahead and remove the file
            NSError *removeFileError = nil;
            if(![fileManager removeItemAtPath:filePath error:&removeFileError]){
                NSLog(@"copying %@ to %@", @NSHostFileLocation, filePath);
                /// Enable sudden termination
                [[NSProcessInfo processInfo] enableSuddenTermination];
                return NO;
            }
        }
        
        /// Create the file
        int fd = open([filePath fileSystemRepresentation], O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_NOFOLLOW, 0640);
        if (fd == -1) {
            NSLog(@" Error copying, file does not exist %@ to %@", @NSHostFileLocation, filePath);
            /// Enable sudden termination
            [[NSProcessInfo processInfo] enableSuddenTermination];
            return NO;
        }
        else {
            
            /// Set the correct file permissions for file, since open(2) with O_CREAT will set permissions based off the umask instead of just what we specified
            if(shouldUseDefaultPermissions){
                fchmod(fd, 0644);   /// hosts file permissions
            }
            else {
                fchmod(fd, 0440);  /// sudoers file permissions
            }
            
            NSFileHandle *myhandle = [[NSFileHandle alloc] initWithFileDescriptor:fd];
            [myhandle writeData:theData];
            close(fd);
            /// Enable sudden termination
            [[NSProcessInfo processInfo] enableSuddenTermination];
            return YES;
        }
    }
    else {
        NSLog(@"copying %@ to %@", @NSHostFileLocation, filePath);
    }
    
    /// Enable sudden termination
    [[NSProcessInfo processInfo] enableSuddenTermination];
    return NO;
}

#pragma mark Flush the DNS Cache


+ (BOOL)didFlushDNSCache
{
    /// Flush the dns cache
    NSTask *mDNSResponderFlushCacheTask = [[NSTask alloc] init];
    mDNSResponderFlushCacheTask.launchPath = @"/usr/bin/killall";
    mDNSResponderFlushCacheTask.arguments = @[@"-HUP", @"mDNSResponder"];
    [mDNSResponderFlushCacheTask launch];
    [mDNSResponderFlushCacheTask waitUntilExit];
    int mDNSResponderFlushCacheTaskStatus = [mDNSResponderFlushCacheTask terminationStatus];
    if(mDNSResponderFlushCacheTaskStatus != 0){
        return NO;
    }
    
    return YES;
}

- (void) dealloc {
    [authorization release];
    [super dealloc];
}

@end
