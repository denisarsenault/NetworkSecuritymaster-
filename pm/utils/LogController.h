//
//  LogController.h
//  MacScan
//
//  Created by Programmer on 7/9/14.
//  Copyright (c) 2014 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import <Foundation/Foundation.h>

typedef NS_ENUM(int, LogMessageType) {
    LogMessageTypeStartedScan,
    LogMessageTypeSkippedItem,
    LogMessageTypeCanceledScan,
    LogMessageTypeMalwareDetected,
    LogMessageTypeFinishedScan, //total files scanned, total malware detected, etc
    LogMessageTypeFinishedCookieScan,   //total cookies scanned, total flash cookies scanned, total tracking cookies detected, etc
    LogMessageTypeCheckingForUpdates,
    LogMessageTypeInstalledUpdate,  //app, helper agent, scan engine, malware definitions, tracking cookie blocklist
    LogMessageTypeCleanedCookies,
    LogMessageTypeCleanedWebFiles,  //not currently used, but might be useful in the future if we expand automatic cookie cleaning to include other web file types
    LogMessageTypeStartedICCFullScan,
    LogMessageTypeStartedICCCustomScan,
    LogMessageTypeFinishedICCScan,  //detected items, cumulative item size
    LogMessageTypeStartedICCCleaning,
    LogMessageTypeFinishedICCCleaning,  //cleaning item statuses, i.e. cleaned, could not clean, skipped
    LogMessageTypeICCCleaningComplete,   //total items cleaned, skipped, could not clean, total file size cleaned
    LogMessageTypeStartedMalwareCleaning,
    LogMessageTypeStartedIsolatingMalware,
    LogMessageTypeStartedTrackingCookieCleaning,
    LogMessageTypeStartedFlashTrackingCookieCleaning,
    LogMessageTypeFinishedIsolatingMalware,
    LogMessageTypeFinishedTrackingCookieCleaning,
    LogMessageTypeFinishedFlashTrackingCookieCleaning,
    LogMessageTypeMalwareCleaningComplete,  //total items isolated, cleaned, skipped, could not isolate, could not clean, etc
    LogMessageTypeStartedQuarantineCleaning,
    LogMessageTypeFinishedQuarantineCleaning,
    LogMessageTypeQuarantineCleaningComplete,    //total items removed from quarantine, etc
    LogMessageTypeCreatingMalwareQuarantine,
    LogMessageTypeShuttingDown,
    LogMessageTypeStartedQuarantineMaintenance,
    LogMessageTypeStartedQuarantineMaintenanceCleaning,
    LogMessageTypeQuarantineMaintenanceComplete,
    LogMessageTypePurgedQuarantine, //for when we remove the quarantine dmg file itself
    LogMessageTypeStartedBrowserSettingsCheck,  //for when we remove extension IDs, reset home page, search settings, etc after cleaning adware
    LogMessageTypeUpdatedBrowserSettings,
    LogMessageTypeFinishedBrowserSettingsCheck,
    LogMessageTypeDetectedCookies    //for automatic cookie cleaning in trial/demo mode
};

typedef NS_ENUM(int, LogErrorType) {
    LogErrorTypeGeneral,
    LogErrorTypeAgentConnectionValidationFailure,   //MacScan Agent
    LogErrorTypeCookieDatabaseAccessFailure,
    LogErrorTypeCookieDatabaseNotFound,
    LogErrorTypeDaemonConnectionInvalidated,    //Daemon Controller
    LogErrorTypeCookieScanServiceConnectionValidationFailure,   //CookieScanService
    LogErrorTypeCookieScanServiceTCBDBLoadFailure,  //CookieScanService
    LogErrorTypeCookieScanServiceCCSLoadFailure,    //CookieScanService
    LogErrorTypeCookieScanCCSLoadFailure,   //CookieScanController
    LogErrorTypeDaemonConnectionValidationFailure,   //MacScanDaemon
    LogErrorTypeDaemonMDDBLoadFailure,              //MacScanDaemon
    LogErrorTypeDaemonLMDBLoadFailure,              //MacScanDaemon
    LogErrorTypeDefinitionsControllerLMDBLoadFailure,
    LogErrorTypeAgentGUILaunchFailure,  //MacScan Agent
    LogErrorTypeUpdateControllerUpdateFailure,    //UpdateController
    LogErrorTypeICCPrefsViewControllerCCSSaveFailure, //ICCPrefsViewController
    LogErrorTypeDaemonControllerGetPathInfoFailure, //Daemon Controller
    LogErrorTypeDaemonControllerGetTrackingCookiesFailure, //Daemon Controller
    LogErrorTypeUpdateControllerTemporaryFileCleanupFailure,    //UpdateController
    LogErrorTypeQuarantineControllerQuarantineCreationFailure,  //QuarantineController
    LogErrorTypeQuarantineControllerQuarantineLoadFailure,   //QuarantineController
    LogErrorTypeQuarantineControllerQuarantineUnloadFailure,   //QuarantineController
    LogErrorTypeDaemonControllerDaemonValidationFailure, //Daemon Controller
    LogErrorTypeDaemonControllerDaemonConnectionFailure,    //Daemon Controller
    LogErrorTypeDaemonControllerDaemonInstallationFailure,    //Daemon Controller
    LogErrorTypeDefinitionsControllerMDDBLoadFailure,   //Definitions Controller
    LogErrorTypeDaemonNotIdleFailure,   //MacScanDaemon
    LogErrorTypeDaemonQuarantineFreeSpaceFailure,   //MacScanDaemon
    LogErrorTypeDaemonQuarantineLoadFailure,    //MacScanDaemon
    LogErrorTypeDaemonControllerUserSMJobRemoveFailure, //Daemon Controller
    LogErrorTypeDaemonSystemSMJobRemoveFailure,   //MacScanDaemon
    LogErrorTypeMalwareScanControllerCheckBackupDestinationsFailure,    //MalwareScanController
    LogErrorTypeDaemonMalwareIsolationFailure,  //MacScanDaemon
    LogErrorTypeQuarantineControllerQuarantineIndexUpdateFailure,
    LogErrorTypeDaemonMalwareRemovalFailure,    //MacScanDaemon
    LogErrorTypeQuarantineViewControllerIndexItemMissing,  //QuarantineViewController
    LogErrorTypeQuarantineViewControllerIndexEntryParseFailure, //QuarantineViewController
    LogErrorTypeScheduledScanItemLoadFailure,   //ScheduledPrefsViewController
    LogErrorTypeScheduledScanSetupFailure,    //ScheduledPrefsViewController
    LogErrorTypeScheduledScanSMJobSubmitFailure,    //ScheduledPrefsViewController
    LogErrorTypeScheduledScanSMJobRemoveFailure,    //ScheduledPrefsViewController
    LogErrorTypeAppDelegateScheduledScanIdentificationFailure,  //AppDelegate
    LogErrorTypeQuarantineControllerQuarantinePurgeFailure, //QuarantineController
    LogErrorTypeDaemonFileHashFailure,   //MacScanDaemon
    LogErrorTypeHelperControllerHelperAgentValidationFailure, //HelperController
    LogErrorTypeQuarantineControllerIndexEntryParseFailure,  //QuarantineController
    LogErrorTypeICCTargetControllerDatabaseAccessFailure,    //ICCTargetController
    LogErrorTypeHelperControllerHelperAgentConnectionFailure,    //Helper Controller
    LogErrorTypeHelperAgentConnectionInvalidated,    //Helper Controller
    LogErrorTypeDaemonFileScanFailure,   //MacScanDaemon
    LogErrorTypeDaemonUninstallFailure,  //MacScanDaemon
    LogErrorTypeDaemonConnectionFailure,    //MacScanDaemon
    LogErrorTypeDaemonMalwareComponentCleaningFailure,    //MacScanDaemon
    LogErrorTypeBrowserPreferencesReadFailure,    //ICCTargetController and DaemonController
    LogErrorTypeBrowserPreferencesWriteFailure,    //ICCTargetController and DaemonController
    LogErrorTypeBrowserPreferencesRemovalFailure,    //DaemonController
    LogErrorTypeDaemonControllerTCSSDBLoadFailure,   //DaemonController
    LogErrorTypeDaemonControllerMSSDBLoadFailure,   //DaemonController
    LogErrorTypeDaemonControllerTCSSDBSaveFailure, //DaemonController
    LogErrorTypeDaemonControllerMSSDBSaveFailure, //DaemonController
    LogErrorTypeHelperAgentLoginItemRegistrationFailure    //NSXPCConnection+LoginItem
};

typedef NS_ENUM(int, LogInfoScanType) {
    LogInfoScanTypeSmart,
    LogInfoScanTypeQuick,
    LogInfoScanTypeFull,
    LogInfoScanTypeCustom,  //check info dict for scan path(s)
    LogInfoScanTypeCookie
};

typedef NS_ENUM(int, LogInfoUpdateType) {
    LogInfoUpdateTypeCombo,
    LogInfoUpdateTypeDefinitions,
    LogInfoUpdateTypeBlocklist,
    LogInfoUpdateTypeApp,
    LogInfoUpdateTypeAgent,
    LogInfoUpdateTypeEngine
};

@interface LogController : NSObject

+ (id)sharedInstance;

- (void)setLogDirectoryPath:(NSString *)logDirPath;
- (void)logMessageWithType:(LogMessageType)messageType andInfo:(NSDictionary *)infoDict;
- (void)logErrorWithType:(LogErrorType)errorType andInfo:(NSDictionary *)infoDict;

@end
