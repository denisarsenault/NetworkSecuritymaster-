//
//  ErrorCodeTextTransformer.m
//  MacScan
//
//  Created by Programmer on 10/23/14.
//  Copyright (c) 2014 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import "ErrorCodeTextTransformer.h"
#import "LogController.h"   //added 10-24-14 for transforming LogErrorTypes into human-readable strings

@implementation ErrorCodeTextTransformer

+ (Class)transformedValueClass {
    return [NSString class];
}

+ (BOOL)allowsReverseTransformation {
    return NO;
}

/*
//old code disabled 10-24-14
- (id)transformedValue:(id)value {
    if (value == nil){
        return value;
    }
    else if([value intValue] == MacScanErrorCodeDefault){
        return @"General error";
    }
    else if([value intValue] == MacScanErrorCodeScanEngineNotIdle){
        return @"Scan engine is busy";
    }
    else if([value intValue] == MacScanErrorCodeScanEngineDefinitionsLoadFailure){
        return @"Scan engine couldn't load malware definitions";
    }
    else if([value intValue] == MacScanErrorCodeScanEngineQuarantineFull){
        return @"Malware quarantine is full";
    }
    else if([value intValue] == MacScanErrorCodeScanEngineQuarantineLoadFailure){
        return @"Couldn't load malware quarantine";
    }
    else {
        return @"General error";  //default if we have something that's not listed here otherwise
    }
    
    return nil;
}
*/

//new code added 10-24-14
- (id)transformedValue:(id)value {
    switch([value intValue])
    {
        case LogErrorTypeGeneral:
            return kMacScanGeneralErrorString;
        case LogErrorTypeAgentConnectionValidationFailure:
            return kMacScanAgentConnectionValidationErrorString;
        case LogErrorTypeCookieDatabaseAccessFailure:
            return kMacScanCookieControllerDatabaseAccessErrorString;
        case LogErrorTypeCookieDatabaseNotFound:
            return kMacScanCookieControllerDatabaseNotFoundErrorString;
        case LogErrorTypeDaemonConnectionInvalidated:
            return kMacScanDaemonControllerConnectionInvalidatedErrorString;
        case LogErrorTypeCookieScanServiceConnectionValidationFailure:
            return kMacScanCookieScanServiceConnectionValidationErrorString;
        case LogErrorTypeCookieScanServiceTCBDBLoadFailure:
            return kMacScanCookieScanServiceTCBDBLoadErrorString;
        case LogErrorTypeCookieScanServiceCCSLoadFailure:
            return kMacScanCookieScanServiceCCSLoadErrorString;
        case LogErrorTypeCookieScanCCSLoadFailure:
            return kMacScanCookieScanCCSLoadErrorString;
        case LogErrorTypeDaemonConnectionValidationFailure:
            return kMacScanDaemonConnectionValidationErrorString;
        case LogErrorTypeDaemonMDDBLoadFailure:
            return kMacScanDaemonMDDBLoadErrorString;
        case LogErrorTypeDaemonLMDBLoadFailure:
            return kMacScanDaemonLMDBLoadErrorString;
        case LogErrorTypeDefinitionsControllerLMDBLoadFailure:
            return kMacScanDefinitionsControllerLMDBLoadErrorString;
        case LogErrorTypeAgentGUILaunchFailure:
            return kMacScanAgentGUILaunchErrorString;
        case LogErrorTypeUpdateControllerUpdateFailure:
            return kMacScanUpdateControllerUpdateErrorString;
        case LogErrorTypeICCPrefsViewControllerCCSSaveFailure:
            return kMacScanICCPrefsViewControllerCCSSaveErrorString;
        case LogErrorTypeDaemonControllerGetPathInfoFailure:
            return kMacScanDaemonControllerGetPathInfoErrorString;
        case LogErrorTypeDaemonControllerGetTrackingCookiesFailure:
            return kMacScanDaemonControllerGetTrackingCookiesErrorString;
        case LogErrorTypeUpdateControllerTemporaryFileCleanupFailure:
            return kMacScanUpdateControllerUpdateCleanupErrorString;
        case LogErrorTypeQuarantineControllerQuarantineCreationFailure:
            return kMacScanQuarantineControllerQuarantineCreationErrorString;
        case LogErrorTypeQuarantineControllerQuarantineLoadFailure:
            return kMacScanQuarantineControllerQuarantineLoadErrorString;
        case LogErrorTypeQuarantineControllerQuarantineUnloadFailure:
            return kMacScanQuarantineControllerQuarantineUnloadErrorString;
        case LogErrorTypeDaemonControllerDaemonValidationFailure:
            return kMacScanDaemonControllerDaemonValidationErrorString;
        case LogErrorTypeDaemonControllerDaemonConnectionFailure:
            return kMacScanDaemonControllerDaemonConnectionErrorString;
        case LogErrorTypeDaemonControllerDaemonInstallationFailure:
            return kMacScanDaemonControllerDaemonInstallationErrorString;
        case LogErrorTypeDefinitionsControllerMDDBLoadFailure:
            return kMacScanDefinitionsControllerMDDBLoadErrorString;
        case LogErrorTypeDaemonNotIdleFailure:
            return kMacScanDaemonNotIdleErrorString;
        case LogErrorTypeDaemonQuarantineFreeSpaceFailure:
            return kMacScanDaemonQuarantineFreeSpaceErrorString;
        case LogErrorTypeDaemonQuarantineLoadFailure:
            return kMacScanDaemonQuarantineLoadErrorString;
        case LogErrorTypeDaemonControllerUserSMJobRemoveFailure:
            return kMacScanDaemonControllerUserSMJobRemoveErrorString;
        case LogErrorTypeDaemonSystemSMJobRemoveFailure:
            return kMacScanDaemonSystemSMJobRemoveErrorString;
        case LogErrorTypeMalwareScanControllerCheckBackupDestinationsFailure:
            return kMacScanMalwareScanControllerCheckBackupDestinationsErrorString;
        case LogErrorTypeDaemonMalwareIsolationFailure:
            return kMacScanDaemonMalwareIsolationErrorString;
        case LogErrorTypeQuarantineControllerQuarantineIndexUpdateFailure:
            return kMacScanQuarantineControllerQuarantineIndexUpdateErrorString;
        case LogErrorTypeDaemonMalwareRemovalFailure:
            return kMacScanDaemonMalwareRemovalErrorString;
        case LogErrorTypeQuarantineViewControllerIndexItemMissing:
            return kMacScanQuarantineViewControllerIndexItemMissingErrorString;
        case LogErrorTypeQuarantineViewControllerIndexEntryParseFailure:
            return kMacScanQuarantineViewControllerIndexEntryParseErrorString;
        case LogErrorTypeScheduledScanItemLoadFailure:
            return kMacScanScheduledScanItemLoadErrorString;
        case LogErrorTypeScheduledScanSetupFailure:
            return kMacScanScheduledScanSetupErrorString;
        case LogErrorTypeScheduledScanSMJobSubmitFailure:
            return kMacScanScheduledScanSMJobSubmitErrorString;
        case LogErrorTypeScheduledScanSMJobRemoveFailure:
            return kMacScanScheduledScanSMJobRemoveErrorString;
        case LogErrorTypeAppDelegateScheduledScanIdentificationFailure:
            return kMacScanAppDelegateScheduledScanIdentificationErrorString;
        case LogErrorTypeQuarantineControllerQuarantinePurgeFailure:
            return kMacScanQuarantineControllerQuarantinePurgeErrorString;
        case LogErrorTypeDaemonFileHashFailure:
            return kMacScanDaemonFileHashErrorString;
        case LogErrorTypeHelperControllerHelperAgentValidationFailure:
            return kMacScanHelperControllerHelperAgentValidationErrorString;
        case LogErrorTypeQuarantineControllerIndexEntryParseFailure:
            return kMacScanQuarantineControllerIndexEntryParseErrorString;
        case LogErrorTypeICCTargetControllerDatabaseAccessFailure:
            return kMacScanICCTargetControllerDatabaseAccessErrorString;
        case LogErrorTypeHelperControllerHelperAgentConnectionFailure:
            return kMacScanHelperControllerHelperAgentConnectionErrorString;
        case LogErrorTypeHelperAgentConnectionInvalidated:
            return kMacScanHelperControllerConnectionInvalidatedErrorString;
        case LogErrorTypeDaemonFileScanFailure:
            return kMacScanDaemonFileScanErrorString;
        case LogErrorTypeDaemonUninstallFailure:
            return kMacScanDaemonUninstallErrorString;
        case LogErrorTypeDaemonConnectionFailure:
            return kMacScanDaemonLostConnectionErrorString;
        case LogErrorTypeDaemonMalwareComponentCleaningFailure:
            return kMacScanDaemonMalwareComponentCleaningErrorString;
        case LogErrorTypeBrowserPreferencesReadFailure:
            return kMacScanBrowserPreferencesReadErrorString;
        case LogErrorTypeBrowserPreferencesWriteFailure:
            return kMacScanBrowserPreferencesWriteErrorString;
        case LogErrorTypeBrowserPreferencesRemovalFailure:
            return kMacScanBrowserPreferencesRemovalErrorString;
        case LogErrorTypeDaemonControllerTCSSDBLoadFailure:
            return kMacScanDaemonControllerTCSSDBLoadErrorString;
        case LogErrorTypeDaemonControllerMSSDBLoadFailure:
            return kMacScanDaemonControllerMSSDBLoadErrorString;
        case LogErrorTypeDaemonControllerTCSSDBSaveFailure:
            return kMacScanDaemonControllerTCSSDBSaveErrorString;
        case LogErrorTypeDaemonControllerMSSDBSaveFailure:
            return kMacScanDaemonControllerMSSDBSaveErrorString;
        case LogErrorTypeHelperAgentLoginItemRegistrationFailure:
            return kMacScanHelperControllerHelperAgentLoginItemRegistrationErrorString;
            
        default:
            return kMacScanUnspecifiedErrorString;  //default if we have something that's not listed here otherwise
    }
}

@end
