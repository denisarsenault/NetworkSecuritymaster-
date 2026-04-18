//
//  CommonProtocols.h
//  MacScan
//
//  Created by Denis Arsenault on 6/8/23.
//  Copyright (c) 2023 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>

// kHelperToolMachServiceName is the Mach service name of the helper tool.  Note that the value
// here has to match the value in the MachServices dictionary in "HelperTool-Launchd.plist".

#define kHelperToolMachServiceName @"com.Hawksnest Softrware LLC.MacScanDaemon"
#define SETTINGS_PLIST_LOCATION "NetworkSecurity/Settings.plist"


#pragma mark MacScan Daemon state and status codes

typedef NS_ENUM(int, DaemonState) { //FUTUREVERSION: The type for enumerations should be NSInteger
    DaemonStateInitializing,
    DaemonStateIdle,
    DaemonStateScanning,
    DaemonStateDoneScanning,
    DaemonStateQuarantining,
    DaemonStateDoneQuarantining,
    DaemonStateError,
    DaemonStateShuttingDown,
    DaemonStateUninstalling
};

//GUI state code added 8-27-14
//do we want to use this when the helper agent is determing whether or not to automatically clean cookies when a browser exits, or do we want to specifcally call a function in the Helper Agent from the GUI telling it to ignore browser exit notifications until we're done with ICC Scan/Cleaning stuff, Malware removal stuff, etc?
//this GUIState can also be used when determining whether or not to start a scheduled scan, etc
typedef NS_ENUM(int, GUIState) {
    GUIStateInitializing,
    GUIStateIdle,
    GUIStateICCScanning,
    GUIStateShowingICCScanResults,
    GUIStateICCCleaning,
    GUIStateShowingICCCleaningResults,
    GUIStateMalwareScanning,
    GUIStateShowingMalwareScanResults,
    GUIStateMalwareCleaning,
    GUIStateShowingMalwareCleaningResults,
    GUIStateQuarantineCleaning,
    GUIStateShowingQuarantineCleaningResults,
    GUIStateQuarantineMaintenanceCleaning,  //for when we're automatically removing items older than X days, when we've reached a certain size, etc
    GUIStateBusy,   //used to stop the helper agent menu items from switching the GUI view to scan logs, scan setup, etc if the GUI is currently busy (i.e. has a modal window active such as the setup wizard or custom cookie settings sheet, or if it's sitting on a scan results screen but the user hasn't yet initiated cleaning for the results
    GUIStateError,
    GUIStateUninstalling
};

typedef NS_ENUM(int, GUIPrefsState) {
    GUIPrefsStateEnableACC, //enable automatic cookie cleaning
    GUIPrefsStateDisableACC,    //disable automatic cookie cleaning
    GUIPrefsStateEnableAllowlistOnlyMode,   //set automatic cookie cleaning to only keep allowlisted cookies, and remove all others
    GUIPrefsStateDisableAllowlistOnlyMode,   //set automatic cookie cleaning to only clean blocklisted cookies, and keep all others
    GUIPrefsStateEnableACCNotification, //enable acc notifications
    GUIPrefsStateDisableACCNotification, //disable acc notifications
    GUIPrefsStateEnableMenuBarIcon, //enable helper agent menu bar icon
    GUIPrefsStateDisableMenuBarIcon,
    GUIPrefsStateEnableAllowlistSuggestions, //enable allowlist suggestions
    GUIPrefsStateDisableAllowlistSuggestions    //disable allowlist suggestions
};
//new scan status code added 5-12-14
typedef NS_ENUM(int, ScanStatus) {
    ScanStatusCheckingForUpdates,
    ScanStatusDownloadingUpdates,
    ScanStatusScanningCookies,
    ScanStatusDoneScanningCookies,
    ScanStatusInitializing,
    ScanStatusInitializingUpdate,
    ScanStatusDoneInitializing,
    ScanStatusScanningProcesses,
    ScanStatusScanningProcessesUpdate,
    ScanStatusDoneScanningProcesses,
    ScanStatusScanningFiles,
    ScanStatusScanningFilesUpdate,
    ScanStatusScanningKnownMalwareLocations,
    ScanStatusDoneScanningFiles,
    ScanStatusError,
    ScanStatusCanceled,
    ScanStatusComplete,
    ScanStatusTerminatingDaemon
};

//new cleaning status code added 6-6-14
typedef NS_ENUM(int, CleaningStatus) {
    CleaningStatusInitializing, //connecting to helper agent/daemon
    CleaningStatusInitializingUpdate,   //creating dmg, mounting dmg, etc
    CleaningStatusDoneInitializing,
    CleaningStatusCleaningTrackingCookies,
    CleaningStatusCleaningTrackingCookiesUpdate,
    CleaningStatusDoneCleaningTrackingCookies,
    CleaningStatusCleaningFlashCookies,
    CleaningStatusCleaningFlashCookiesUpdate,
    CleaningStatusDoneCleaningFlashCookies,
    CleaningStatusIsolatingMalware,
    CleaningStatusIsolatingMalwareUpdate,
    CleaningStatusDoneIsolatingMalware,
    CleaningStatusRemovingMalware,
    CleaningStatusRemovingMalwareUpdate,
    CleaningStatusDoneRemovingMalware,
    CleaningStatusError,
    CleaningStatusCanceled,
    CleaningStatusComplete,
    CleaningStatusTerminatingDaemon
};

//quarantine maintenance status codes added 11-12-14
typedef NS_ENUM(int, QuarantineMaintenanceStatus) {
    QuarantineMaintenanceStatusInitializing, //checking for quarantine dmg
    QuarantineMaintenanceStatusLoading,   //loading quarantine
    QuarantineMaintenanceStatusCheckingItems,
    QuarantineMaintenanceStatusRemovingItems,
    QuarantineMaintenanceStatusUnloading,   //unloading quarantine
    QuarantineMaintenanceStatusComplete,
    QuarantineMaintenanceStatusTerminatingDaemon
};

#pragma mark ICC Scan status codes

typedef NS_ENUM(int, ICCScanType) {
    ICCScanTypeCookie,  //should we move this to MalwareScanType enum instead?
    ICCScanTypeFull,
    ICCScanTypeCustom
};

#pragma mark ICC Stuff
typedef NS_ENUM(int, ICCItemClassification) {
    ICCItemClassificationBrowsingHistory,
    ICCItemClassificationBrowsingHistoryDB, //newer versions of Safari, added 11-19-14
    ICCItemClassificationBrowsingHistoryIndex,
    ICCItemClassificationBrowsingHistoryArchive,   //chrome
    ICCItemClassificationCache,
    ICCItemClassificationHistoryProviderCache,    //chrome
    ICCItemClassificationMediaCache,    //chrome
    ICCItemClassificationMetadataCache,
    ICCItemClassificationOfflineCache,
    ICCItemClassificationThumbnailsCache,   //firefox
    ICCItemClassificationWebpagePreviewsCache,
    ICCItemClassificationCookies,
    ICCItemClassificationDownloadHistory,
    ICCItemClassificationFlashCookies,
    ICCItemClassificationHistory,   //flash cookies
    ICCItemClassificationSharedObjects,  //flash cookies
    ICCItemClassificationLegacyCache,    //older versions of Firefox that don't use cache2, added 11-19-14
    ICCItemClassificationFSDataCache,    //newer versions of Safari, added 11-19-14
    ICCItemClassificationLastSession,
    ICCItemClassificationLastSessionBackup, //for firefox
    ICCItemClassificationLastSessionBackupDirectory,    //also for firefox
    ICCItemClassificationOpenWindows,
    ICCItemClassificationLastSessionTabs,    //chrome
    ICCItemClassificationWebKitCache,    //newer versions of Safari, added 10-3-15
};

typedef NS_ENUM(int, ICCTargetTag) {
    ICCTargetTagChrome,
    ICCTargetTagChromium,
    ICCTargetTagFirefox,
    ICCTargetTagFlashCookies,
    ICCTargetTagSafari
};

#pragma mark Scan and Quarantine status codes

typedef NS_ENUM(int, MalwareScanType) {
    MalwareScanTypeSmart,
    MalwareScanTypeQuick,
    MalwareScanTypeFull,
    MalwareScanTypeCustom,
    MalwareScanTypeCookie
};

typedef NS_ENUM(int, CleaningItemStatus) {
    CleaningItemStatusSkipped,
    CleaningItemStatusWaiting,
    CleaningItemStatusCleaning,
    CleaningItemStatusQuarantining,
    CleaningItemStatusRemoving,
    CleaningItemStatusUnquarantining,
    CleaningItemStatusCleaned,    //for tracking and flash cookies
    CleaningItemStatusQuarantined,  //for malware
    CleaningItemStatusRemoved,  //when deleting items from quarantine
    CleaningItemStatusUnquarantined,
    CleaningItemStatusCleaningError,   //could not clean
    CleaningItemStatusQuarantiningError, //could not quarantine
    CleaningItemStatusRemovingError,    //could not delete item from quarantine
    CleaningItemStatusUnquarantiningError  //could not unquarantine item
};

typedef NS_ENUM(int, ScanResultItemType) {
    ScanResultItemTypeTrackingCookie,
    ScanResultItemTypeFlashCookie,
    ScanResultItemTypeAdware,
    ScanResultItemTypeDropper,
    ScanResultItemTypeExploit,
    ScanResultItemTypeHackTool,
    ScanResultItemTypeHybridThreat,
    ScanResultItemTypeKeylogger,
    ScanResultItemTypeMalware,
    ScanResultItemTypePUA,
    ScanResultItemTypePOC,
    ScanResultItemTypeRansomware,
    ScanResultItemTypeRAT,
    ScanResultItemTypeRootkit,
    ScanResultItemTypeScareware,
    ScanResultItemTypeSpyware,
    ScanResultItemTypeTrojanHorse,
    ScanResultItemTypeVirus,
    ScanResultItemTypeWorm
};

typedef NS_OPTIONS(NSInteger, CleaningOption) { //FUTUREVERSION: change to NSUInteger? if so, we need to change it in mdg and any code related to this that references integerValue for nsnumbers
    CleaningOptionResetBrowsers = 1 << 0,
    CleaningOptionCheckLaunchdConf = 1 << 1,
    CleaningOptionCheckSharingSettings = 1 << 2,
    CleaningOptionFlushDNSCache = 1 << 3,
    CleaningOptionCheckHostsFile = 1 << 4,
    CleaningOptionCheckSudoersFile = 1 << 5  //don't edit or remove these entries, only add new ones after this
};

#pragma mark MacScan Helper Agent state codes

typedef NS_ENUM(int, HelperAgentState) {
    HelperAgentStateInitializing,
    HelperAgentStateIdle,
    HelperAgentStateBusy,
    HelperAgentStateShowLogs,
    HelperAgentStateShowPreferences,
    HelperAgentStateShowScanSetup,
    HelperAgentStateShowICCSetup,
    HelperAgentStateShowScheduler,
    HelperAgentStateUninstallMacScan
};

#pragma mark - MacScan GUI Protocol
// Protocol implemented by the MacScan GUI and called by the helper agent
@protocol MacScanGUIProtocol

@required

- (void)showScanLog;
- (void)showPreferences;
- (void)showScanSetup;
- (void)showICCSetup;
- (void)showScanScheduler;
- (void)uninstallMacScan;
- (void)getGUIStateWithReply:(void(^)(GUIState guiState))reply; //might not need to use this, we'll have to see (but it still might be useful for the scan scheduler launchd task to check in before starting a scheduled scan
// This command returns the current state of the main GUI app. This will be used when checking to see if
// certain actions should be performed, such as automatic cookie cleaning or starting a scheduled scan

@end

#pragma mark - MacScan Helper Protocol
// Protocol implemented by the helper agent and called by the MacScan GUI
@protocol MacScanHelperProtocol

@required

- (void)getHelperVersionWithReply:(void(^)(NSString *helperVersion))reply;
// This command simply returns the version number of the helper agent. It's a good idea to include a
// command like this so you can handle app updates cleanly.

- (void)getHelperStateWithReply:(void(^)(HelperAgentState helperAgentState))reply;
// This command returns the current state of the menu bar helper agent. This will be used when checking to see if
// the user clicked the menu item to show preferencs, scan logs, start a scan, etc.

- (void)guiChangedPrefsStateNotification:(GUIPrefsState)guiPrefsState;
// This command tells the menu bar helper when the MS3 prefs have changed for automatic cookie cleaning

- (void)terminateHelper;
// This command tells the menu bar helper agent to shut itself down. This will be called whenever we update to a newer version of the helper agent.

@optional

- (void)guiChangedStateNotification:(GUIState)guiState; //might not need to use this, we'll have to see if it's easier to just check in with the GUI via getGUIStateWithReply instead
// This command returns the current state of the main GUI app. This will be used when checking to see if
// certain actions should be performed, such as automatic cookie cleaning or starting a scheduled scan

@end

#pragma mark - Daemon Controller Protocol
// Protocol implemented by the MacScan GUI and called by the privileged helper tool
@protocol MacScanDaemonControllerProtocol

@required

- (void)statusUpdate:(NSDictionary *)statusDict;
- (void)cleaningStatusUpdate:(NSDictionary *)cleaningStatusDict;
//- (void)removeUserLaunchdJobWithPID:(NSNumber *)pid;  //old code disabled 12-4-14
- (void)removeUserLaunchdJobWithPID:(NSNumber *)pid withReply:(void(^)(BOOL didRemoveJob, NSString *jobLabel))reply;    //new code added 12-4-14
- (void)unsetUserLaunchdEVWithReply:(void(^)(BOOL didUnsetUserEV))reply;    //new code added 5-1-15
//- (void)daemonWillTerminate;  //old code disabled 11-29-14
- (void)daemonWillTerminateWithReply:(void(^)(NSString *receivedTerminationMessage))reply;   //new code added 11-29-14

@end

#pragma mark - MacScan Daemon Protocol
// Protocol implemented by the privileged helper tool and called by the MacScan GUI
@protocol MacScanDaemonProtocol

@required

//- (void)getDaemonInfoWithReply:(void(^)(NSDictionary *daemonInfo))reply;
//- (void)getDaemonInfoWithReply:(void(^)(NSString *daemonVersion, DaemonState daemonState))reply;
- (void)getDaemonInfoWithOptions:(NSDictionary *)infoOptions andReply:(void(^)(NSString *daemonVersion, DaemonState daemonState))reply;
//This command returns information on the scan daemon, including the version number of the privileged helper tool
// and the current state of the scan engine daemon. This will be used when checking to see if the scan engine needs
// to be updated, and to see if a scheduled scan should start to make sure we're not running two scans at once.

//new startScan code added 10-20-22
- (void)startScanWithPaths:(NSArray *)scanPaths andOptions:(NSDictionary *)scanOptions;
// This command starts a malware scan with the specified type and scan options.

- (void)cancelScan; //new code added 9-29-14
// This command cancels the currently running malware scan.

- (void)quarantineItemsWithInfo:(NSArray *)quarantineItems andOptions:(NSDictionary *)quarantineOptions;
// This command quarantines the items listed in the array with the specified quarantine options.

- (void)deleteQuarantineItemsWithInfo:(NSArray *)quarantineItems andOptions:(NSDictionary *)quarantineOptions;
// This command deletes items listed in the array from the quarantine with the specified quarantine options.

//- (void)terminateDaemon;
- (void)terminateDaemonWithOptions:(NSDictionary *)terminationOptions;
// This command tells the scan engine daemon to shut itself down. This will be called whenever we're done using the daemon so the time spent with the privileged helper tool running (as root) is minimized.

- (void)uninstallDaemon;    //new code added 11-19-14
// This command tells the scan engine daemon to uninstall itself. This will be called when the user clicks the "Uninstall MacScan" menu item.

@end
