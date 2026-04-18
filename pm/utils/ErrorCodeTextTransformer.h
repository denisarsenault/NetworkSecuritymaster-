//
//  ErrorCodeTextTransformer.h
//  MacScan
//
//  Created by Programmer on 10/23/14.
//  Copyright (c) 2014 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>
//#import "CommonProtocols.h"   //disabled 10-24-14

#define kMacScanGeneralErrorString @"General error"
#define kMacScanUnspecifiedErrorString @"Unspecified error"

#define kMacScanAgentConnectionValidationErrorString @"MacScan Helper Agent couldn't validate the connection"

#define kMacScanCookieControllerDatabaseAccessErrorString @"Couldn't access cookie database file"
#define kMacScanCookieControllerDatabaseNotFoundErrorString @"Cookie database file doesn't exist"

#define kMacScanDaemonControllerConnectionInvalidatedErrorString @"Connection to the MacScan Daemon was invalidated"

#define kMacScanCookieScanServiceConnectionValidationErrorString @"MacScan Cookie Scan Service couldn't validate the connection"
#define kMacScanCookieScanServiceTCBDBLoadErrorString @"MacScan Cookie Scan Service couldn't load the tracking cookie blocklist"
#define kMacScanCookieScanServiceCCSLoadErrorString @"MacScan Cookie Scan Service couldn't load the custom cookie settings"

#define kMacScanCookieScanCCSLoadErrorString @"MacScan couldn't load the custom cookie settings"

#define kMacScanDaemonConnectionValidationErrorString @"MacScan Daemon couldn't validate the connection"
#define kMacScanDaemonMDDBLoadErrorString @"MacScan Daemon couldn't load the malware definitions database"
#define kMacScanDaemonLMDBLoadErrorString @"MacScan Daemon couldn't load lmdb"

#define kMacScanDefinitionsControllerLMDBLoadErrorString @"MacScan couldn't load lmdb"

#define kMacScanAgentGUILaunchErrorString @"MacScan Helper Agent couldn't launch MacScan app"

#define kMacScanUpdateControllerUpdateErrorString @"MacScan update failed"

#define kMacScanICCPrefsViewControllerCCSSaveErrorString @"MacScan couldn't save the custom cookie settings"

#define kMacScanDaemonControllerGetPathInfoErrorString @"MacScan was unable to locate the malware definitions database"

#define kMacScanDaemonControllerGetTrackingCookiesErrorString @"MacScan was unable to scan for tracking cookies"

#define kMacScanUpdateControllerUpdateCleanupErrorString @"MacScan update cleanup error"

#define kMacScanQuarantineControllerQuarantineCreationErrorString @"MacScan couldn't create the malware quarantine"

#define kMacScanQuarantineControllerQuarantineLoadErrorString @"MacScan couldn't load the malware quarantine"

#define kMacScanQuarantineControllerQuarantineUnloadErrorString @"MacScan couldn't unload the malware quarantine"

#define kMacScanDaemonControllerDaemonValidationErrorString @"MacScan couldn't validate the MacScan Daemon"

#define kMacScanDaemonControllerDaemonConnectionErrorString @"MacScan encountered an error with the MacScan Daemon connection"

#define kMacScanDaemonControllerDaemonInstallationErrorString @"MacScan encountered an error installing the MacScan Daemon"

#define kMacScanDefinitionsControllerMDDBLoadErrorString @"MacScan couldn't load the malware definitions database"

#define kMacScanDaemonNotIdleErrorString @"MacScan Daemon is busy"

#define kMacScanDaemonQuarantineFreeSpaceErrorString @"Not enough free space in malware quarantine"

#define kMacScanDaemonQuarantineLoadErrorString @"MacScan Daemon couldn't load the malware quarantine"

#define kMacScanDaemonControllerUserSMJobRemoveErrorString @"MacScan couldn't remove a user launchd job"

#define kMacScanDaemonSystemSMJobRemoveErrorString @"MacScan Daemon couldn't remove a system launchd job"

#define kMacScanMalwareScanControllerCheckBackupDestinationsErrorString @"MacScan couldn't get time machine backup information"

#define kMacScanDaemonMalwareIsolationErrorString @"MacScan Daemon encountered an error isolating malware"

#define kMacScanQuarantineControllerQuarantineIndexUpdateErrorString @"MacScan couldn't update the malware quarantine index"

#define kMacScanDaemonMalwareRemovalErrorString @"MacScan Daemon encountered an error removing malware"

#define kMacScanQuarantineViewControllerIndexItemMissingErrorString @"A previously quarantined item no longer exists on disk, it's entry will be removed from the quarantine list"  //change this? used to be @"MacScan couldn't remove the specified item from quarantine, it will no longer appear in the quarantine list"

#define kMacScanQuarantineViewControllerIndexEntryParseErrorString @"MacScan couldn't load information for a quarantine index entry item"

#define kMacScanScheduledScanItemLoadErrorString @"MacScan couldn't load information for a scheduled scan item"
#define kMacScanScheduledScanSetupErrorString @"MacScan couldn't set up scheduled scans"
#define kMacScanScheduledScanSMJobSubmitErrorString @"MacScan couldn't submit a launchd job for scheduled scans"
#define kMacScanScheduledScanSMJobRemoveErrorString @"MacScan couldn't remove the launchd job for scheduled scans"

#define kMacScanAppDelegateScheduledScanIdentificationErrorString @"MacScan couldn't determine which type of scheduled scan to run"

#define kMacScanQuarantineControllerQuarantinePurgeErrorString @"MacScan couldn't purge the malware quarantine"

#define kMacScanDaemonFileHashErrorString @"MacScan Daemon encountered an error scanning a file"

#define kMacScanHelperControllerHelperAgentValidationErrorString @"MacScan couldn't validate the MacScan Helper Agent"

#define kMacScanQuarantineControllerIndexEntryParseErrorString @"MacScan couldn't load information for a quarantine index entry item"

#define kMacScanICCTargetControllerDatabaseAccessErrorString @"MacScan encountered a database error"

#define kMacScanHelperControllerHelperAgentConnectionErrorString @"MacScan encountered an error with the MacScan Helper Agent connection"

#define kMacScanHelperControllerConnectionInvalidatedErrorString @"Connection to the MacScan Helper Agent was invalidated"

#define kMacScanDaemonFileScanErrorString @"MacScan Daemon encountered an error scanning a file"

#define kMacScanDaemonUninstallErrorString @"MacScan Daemon encountered an uninstall error"

#define kMacScanDaemonLostConnectionErrorString @"MacScan Daemon encountered an error and will now shut down"

#define kMacScanDaemonMalwareComponentCleaningErrorString @"MacScan Daemon encountered an error cleaning a malware component"

#define kMacScanBrowserPreferencesReadErrorString @"MacScan encountered an error loading a browser preferences file"

#define kMacScanBrowserPreferencesWriteErrorString @"MacScan encountered an error updating a browser preferences file"

#define kMacScanBrowserPreferencesRemovalErrorString @"MacScan encountered an error removing a browser preferences file"

#define kMacScanDaemonControllerTCSSDBLoadErrorString @"MacScan couldn't load previous cookie scan statistics"

#define kMacScanDaemonControllerTCSSDBSaveErrorString @"MacScan couldn't save cookie scan statistics"

#define kMacScanDaemonControllerMSSDBLoadErrorString @"MacScan couldn't load previous malware scan statistics"

#define kMacScanDaemonControllerMSSDBSaveErrorString @"MacScan couldn't save malware scan statistics"

#define kMacScanHelperControllerHelperAgentLoginItemRegistrationErrorString @"MacScan encountered an error registering the MacScan Helper Agent as a login item"

@interface ErrorCodeTextTransformer : NSValueTransformer

+ (Class)transformedValueClass;
+ (BOOL)allowsReverseTransformation;
- (id)transformedValue:(id)value;

@end
