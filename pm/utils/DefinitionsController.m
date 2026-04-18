//
//  DefinitionsController.m
//  MacScan
//
//  Created by Programmer on 6/27/14.
//  Copyright (c) 2014 Hawksnest Softrware LLC.com, Inc. All rights reserved.
//

#import "DefinitionsController.h"
#import "MalwareScanResultItem.h"   //added 10-16-14
#import "CommonProtocols.h"
#import "LogController.h"
#import "MalwareClassificationTextTransformer.h"    //added 10-16-14

//for hex string to bytes conversions
#import "QHex.h"

#import "SMVersionComparator.h" //added 12-7-15 for version comparisons

#import <SystemConfiguration/SystemConfiguration.h> //added 6-13-16 for network connection status check before checking for defs updates

@implementation DefinitionsController {
    NSTimer *retryNetworkConnectionTimer;
}

@synthesize delegate;

- (NSString *)definitionsVersion
{
    NSString *versionString = nil;
    
    NSDictionary *defsDict = [self definitionsDictionary];
    if(defsDict != nil){
        versionString = [defsDict objectForKey:@"mddbVersion"];
    }
    
    return versionString;
}

- (NSDictionary *)definitionsDictionary
{
    NSDictionary *defsDict = nil;
    
    if([[NSFileManager defaultManager] fileExistsAtPath:kMacScanDefinitionsLocation]){
        //try loading from Application Support
        defsDict = [self decodedDictionaryAtPath:[NSURL fileURLWithPath:kMacScanDefinitionsLocation]];
        if(defsDict != nil){
            return defsDict;
        }
    }
    
    if([[NSFileManager defaultManager] fileExistsAtPath:kMacScanDefinitionsDefaultLocation]){
        //fall back to default location
        defsDict = [self decodedDictionaryAtPath:[NSURL fileURLWithPath:kMacScanDefinitionsDefaultLocation]];
        if(defsDict != nil){
            return defsDict;
        }
    }
    
    return nil; //we couldn't load either ofØ the definitions files; try and download an update or else prompt user to reinstall
}

- (NSString *)definitionsPath
{
    NSDictionary *defsDict = nil;
    
    if([[NSFileManager defaultManager] fileExistsAtPath:kMacScanDefinitionsLocation]){
        //try loading from Application Support
        defsDict = [self decodedDictionaryAtPath:[NSURL fileURLWithPath:kMacScanDefinitionsLocation]];
        if(defsDict != nil){
            return kMacScanDefinitionsLocation;
        }
    }
    
    if([[NSFileManager defaultManager] fileExistsAtPath:kMacScanDefinitionsDefaultLocation]){
        //fall back to default location
        defsDict = [self decodedDictionaryAtPath:[NSURL fileURLWithPath:kMacScanDefinitionsDefaultLocation]];
        if(defsDict != nil){
            return kMacScanDefinitionsDefaultLocation;
        }
    }
    
    return nil; //we couldn't load either of the definitions files
}

- (NSString *)lmdbPath
{
    if([[NSFileManager defaultManager] fileExistsAtPath:kMacScanLMDBLocation] && [self validateFileAtPath:[NSURL fileURLWithPath:kMacScanLMDBLocation]]){
        //try loading from Application Support
        return kMacScanLMDBLocation;
    }
    
    if([[NSFileManager defaultManager] fileExistsAtPath:kMacScanLMDBDefaultLocation] && [self validateFileAtPath:[NSURL fileURLWithPath:kMacScanLMDBDefaultLocation]]){
        //fall back to default location
        return kMacScanLMDBDefaultLocation;
    }
    
    return nil; //we couldn't load either of the definitions files
}

- (NSString *)blocklistVersion
{
    NSString *versionString = nil;
    
    NSDictionary *blocklistDict = [self blocklistDictionary];
    if(blocklistDict != nil){
        versionString = [blocklistDict objectForKey:@"tcbdbVersion"];
    }
    
    return versionString;
}

- (NSDictionary *)blocklistDictionary
{
    NSDictionary *blocklistDict = nil;
    
    if([[NSFileManager defaultManager] fileExistsAtPath:kMacScanBlocklistLocation]){
        //try loading from Application Support
        blocklistDict = [self decodedDictionaryAtPath:[NSURL fileURLWithPath:kMacScanBlocklistLocation]];
        if(blocklistDict != nil){
            return blocklistDict;
        }
    }
    
    if([[NSFileManager defaultManager] fileExistsAtPath:kMacScanBlocklistDefaultLocation]){
        //fall back to default location
        blocklistDict = [self decodedDictionaryAtPath:[NSURL fileURLWithPath:kMacScanBlocklistDefaultLocation]];
        if(blocklistDict != nil){
            return blocklistDict;
        }
    }
    
    return nil; //we couldn't load either of the blocklist files; try and download an update or else prompt user to reinstall
}

#pragma mark Get the block list path

- (NSString *)blocklistPath
{
    NSDictionary *blocklistDict = nil;
    
    if([[NSFileManager defaultManager] fileExistsAtPath:kMacScanBlocklistLocation]){
        //try loading from Application Support
        blocklistDict = [self decodedDictionaryAtPath:[NSURL fileURLWithPath:kMacScanBlocklistLocation]];
        if(blocklistDict != nil){
            return kMacScanBlocklistLocation;
        }
    }
    
    if([[NSFileManager defaultManager] fileExistsAtPath:kMacScanBlocklistDefaultLocation]){
        //fall back to default location
        blocklistDict = [self decodedDictionaryAtPath:[NSURL fileURLWithPath:kMacScanBlocklistDefaultLocation]];
        if(blocklistDict != nil){
            return kMacScanBlocklistDefaultLocation;
        }
    }
    
    return nil; //we couldn't load either of the blocklist files
}

- (NSDictionary *)decodedDictionaryAtPath:(NSURL *)path
{
    NSNumber *isFile = nil;
    NSError *error = nil;
    if ([path getResourceValue:&isFile forKey:NSURLIsRegularFileKey error:&error] && [isFile boolValue])
    {
        NSData *encodedDataFromFile = [NSData dataWithContentsOfFile: [path path]
                                                             options: 0
                                                               error: &error];
        
        if(encodedDataFromFile != nil){
            NSData *decodedData = [self decodedDataWithData:encodedDataFromFile];
            
            if(decodedData != nil){
                //check the malware definitions file to make sure we signed it
                SecStaticCodeRef staticCode = NULL;
                SecStaticCodeCreateWithPath((__bridge CFURLRef)path, kSecCSDefaultFlags, &staticCode);
                
                if (staticCode)
                {
                    SecRequirementRef    requirement;
                    OSStatus             stErr;
                    
                //    "certificate leaf = H\"057DD9236C5B525A8B30D4A9903EDF6DB2F6C72D\""    //old requirement string, disabled 5-18-17
                    stErr = SecRequirementCreateWithString( CFSTR( "certificate leaf[subject.OU] = \"76W2LW5UNP\"" ), kSecCSDefaultFlags, &requirement); //new requirement string, added 5-18-17    //to do: do we want to add anchor trusted to the requirement?
                    
                    OSStatus signatureCheckResult = SecStaticCodeCheckValidityWithErrors(staticCode, kSecCSDefaultFlags, requirement, NULL);
                    CFRelease(staticCode);
                    
                    if(signatureCheckResult == errSecSuccess){
                        NSData *decryptedData = [self parseContentWithData:decodedData];
                        
                        if(decryptedData != nil){
                            NSError *plistError = nil;
                            NSDictionary *temp = (NSDictionary *)[NSPropertyListSerialization
                                                                  propertyListWithData:decryptedData
                                                                  options:0
                                                                  format:NULL
                                                                  error:&plistError];
                            if (!temp) {
                                LogController *logController = [LogController sharedInstance];
                                [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"serialization failure: %@", plistError]}];
                            }
                            else {
                                //check minimum engine requirement value here and compare against app version
                                /// DLA used for NetworkSecurity
                                //NSString *installedEngineVersion = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleVersion"];
                                NSString *installedEngineVersion = @"3.1";
                                NSString *requiredEngineVersion = [temp objectForKey:@"minimumEngineVersion"];
                            //    if(installedEngineVersion == nil || requiredEngineVersion == nil || [installedEngineVersion compare:requiredEngineVersion options:NSNumericSearch] == NSOrderedAscending){
                                if(installedEngineVersion == nil || requiredEngineVersion == nil || [[SMVersionComparator defaultComparator] compareVersion:installedEngineVersion toVersion:requiredEngineVersion] == NSOrderedAscending){
                                    //the minimum engine version requirement is higher than what we're running here so log an error and we'll return nil
                                    LogController *logController = [LogController sharedInstance];
                                    [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : @"Minimum engine version requirement not met"}];
                                }
                                else {
                                    return temp;
                                }
                            }
                        }
                        else {
                            LogController *logController = [LogController sharedInstance];
                            [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : @"Unable to parse content"}];
                        }
                    }
                    else {
                        LogController *logController = [LogController sharedInstance];
                        [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"SecStaticCodeCheckValidityWithErrors = %d", signatureCheckResult]}];
                    }
                }
            }
            else {
                LogController *logController = [LogController sharedInstance];
                [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : @"Incorrect format"}];
            }
        }
    }
    else {
        if(error){
            LogController *logController = [LogController sharedInstance];
            [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"Unable to get file info: %@", error]}];
        }
        else {
            LogController *logController = [LogController sharedInstance];
            [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : @"Missing or incorrect file type"}];
        }
    }
    
    return nil;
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
                [logController logErrorWithType:LogErrorTypeDefinitionsControllerLMDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"SecStaticCodeCheckValidityWithErrors = %d", signatureCheckResult]}];
            }
        }
    }
    else {
        if(error){
            LogController *logController = [LogController sharedInstance];
            [logController logErrorWithType:LogErrorTypeDefinitionsControllerLMDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"Unable to get file info: %@", error]}];
        }
        else {
            LogController *logController = [LogController sharedInstance];
            [logController logErrorWithType:LogErrorTypeDefinitionsControllerLMDBLoadFailure andInfo:@{@"errorExtraInfo" : @"Incorrect file type"}];
        }
    }
    
    return NO;
}

#pragma mark code for malware scan results parsing
- (NSArray *)parsedMalwareResults:(NSArray *)detectedMalware
{
    NSMutableArray *mutParsedMalwareArray = [[NSMutableArray alloc] initWithCapacity:0];
    
    NSDictionary *defsDict = [self definitionsDictionary];
    if(defsDict != nil){
        NSArray *familiesArray = [[NSArray alloc] initWithArray:[defsDict objectForKey:@"families"]];
        NSDictionary *classificationIndexDict = [defsDict objectForKey:@"classificationIndex"];
        NSDictionary *classificationDescriptionIndexDict = [defsDict objectForKey:@"classificationDescriptionIndex"];
        
        NSDictionary *platformIndexDict = [defsDict objectForKey:@"platformIndex"];
        
        MalwareClassificationTextTransformer *malwareClassificationTextTransformer = [[MalwareClassificationTextTransformer alloc] init];
        [NSValueTransformer setValueTransformer:malwareClassificationTextTransformer forName:@"MalwareClassificationTextTransformer"];  //do we want to switch this or sync it up with the classification index from the definitions?
        
        NSString *familyPredicateString = [NSString stringWithFormat:@"familyID == $FAMILY_ID"];
        NSPredicate *familyPredicate = [NSPredicate predicateWithFormat:familyPredicateString];
        
        NSString *variantPredicateString = [NSString stringWithFormat:@"variantID == $VARIANT_ID"];
        NSPredicate *variantPredicate = [NSPredicate predicateWithFormat:variantPredicateString];
        
        for(NSDictionary *detectedItemDict in detectedMalware){
            //get the parent id for the detected item, split the string into the component parts and do the lookup for the correct information for that malware family and variant
            NSString *detectedItemParentID = [detectedItemDict objectForKey:@"parentID"];
            NSArray *parentIDComponents = [detectedItemParentID componentsSeparatedByString:@"."];
            NSString *parentFamilyID = parentIDComponents[0];
            NSString *parentVariantID = parentIDComponents[1];
            
            NSNumber *parentFamilyIDNumber = [NSNumber numberWithInt:[parentFamilyID intValue]];
            NSNumber *parentVariantIDNumber = [NSNumber numberWithInt:[parentVariantID intValue]];
            
            //get the malware family entry that matchs this parentFamilyID
            NSDictionary *familyVariables = @{ @"FAMILY_ID" : parentFamilyIDNumber };
            NSPredicate *localFamilyPredicate = [familyPredicate predicateWithSubstitutionVariables:familyVariables];
            NSArray *familyMatchArray = [familiesArray filteredArrayUsingPredicate:localFamilyPredicate];
            
            if([familyMatchArray count] > 0){
                //get the info for the malware family
                NSDictionary *familyMatchDict = familyMatchArray[0];
                NSString *familyName = familyMatchDict[@"familyName"];
                NSNumber *classification = familyMatchDict[@"classification"];
                NSNumber *threatLevel = familyMatchDict[@"threatLevel"];
                NSNumber *platform = familyMatchDict[@"platform"];
                NSString *description = familyMatchDict[@"description"];
                NSNumber *cleaningOptions = familyMatchDict[@"cleaningOptions"];    //if there aren't any cleaning options specified for a particular piece of malware, this will just be nil
                
                //get the malware variant entry that matchs this parentVariantID
                NSDictionary *variantVariables = @{ @"VARIANT_ID" : parentVariantIDNumber };
                NSPredicate *localVariantPredicate = [variantPredicate predicateWithSubstitutionVariables:variantVariables];
                NSArray *variantMatchArray = [familyMatchDict[@"variants"] filteredArrayUsingPredicate:localVariantPredicate];
                
                if([variantMatchArray count] > 0){
                    //get the info for the malware variant
                    NSDictionary *variantMatchDict = variantMatchArray[0];
                    NSString *variantName = variantMatchDict[@"variantName"];
                    
                    NSString *malwareName = [NSString stringWithFormat:@"%@.%@", familyName, variantName];
                    NSString *classificationString = [classificationIndexDict objectForKey:[classification stringValue]];
                    NSString *platformString = [platformIndexDict objectForKey:[platform stringValue]];
                    NSString *displayName = [NSString stringWithFormat:@"%@: %@/%@", classificationString, platformString, malwareName];    //include the platform identifier as part of the display name, i.e. Trojan Horse: OSX/DNSChanger.B
                    NSString *descriptionString = [NSString stringWithFormat:@"%@ %@", description, [classificationDescriptionIndexDict objectForKey:[classification stringValue]]]; //new code added 4-9-15 for extra description information based off of classification
                    
                    //new malware result item code added 10-16-14
                    //can we use value transformers for any of these?
                    MalwareScanResultItem *aResultItem = [MalwareScanResultItem newScanResultItem];
                    aResultItem.isChecked = [NSNumber numberWithBool:YES];
                    aResultItem.threatLevel = threatLevel;
                    //    aResultItem.classification = [NSNumber numberWithInt:[classification intValue]];    //old code disabled 10-16-14
                    aResultItem.classification = [malwareClassificationTextTransformer reverseTransformedValue:classificationString];    //new code added 10-16-14
                    aResultItem.name = [NSString stringWithString:malwareName];
                    
                    aResultItem.displayName = [NSString stringWithString:displayName]; //replace this with value transformers instead?
                    aResultItem.path = [detectedItemDict objectForKey:@"path"]; //Do we need to retain this?
                    aResultItem.value = nil; //switch this to back to @"" instead? //changed from @"" to nil on 12-3-14
                 //   aResultItem.description = [NSString stringWithString:description];    //only code disabled 4-9-15
                    aResultItem.description = [NSString stringWithString:descriptionString];  //new code added 4-9-15 for extra description information based off of classification
                    aResultItem.identifier = nil;  //we need this for identifying which browser owns each specific tracking cookie or flash cookie. Not needed for malware result items. //switch this to back to @"" instead? changed from @"" to nil on 12-3-14
                    aResultItem.bundlePath = [detectedItemDict objectForKey:@"bundlePath"];
                    aResultItem.parentID = detectedItemParentID;
                    aResultItem.isDirectory = [detectedItemDict objectForKey:@"isDirectory"];   //added 4-23-15 for checking for isolation conflicts with name pattern match items that are directories
                    aResultItem.cleaningOptions = cleaningOptions;  //we'll check if this is nil when we're determining the cleaning options for all malware items selected for quarantine
                    aResultItem.status = [NSNumber numberWithInt:CleaningItemStatusWaiting];
                    
                    [mutParsedMalwareArray addObject:aResultItem];
                }
            }
        }
    }
    
    return (NSArray *)[mutParsedMalwareArray copy];
}

#pragma mark code for malware quarantine index parsing

- (NSArray *)infoForFamiliesInSet:(NSSet *)familySet
{
    NSMutableArray *mutFamilyInfoArray = [[NSMutableArray alloc] initWithCapacity:0];
    NSDictionary *defsDict = [self definitionsDictionary];
    if(defsDict != nil){
        NSArray *familiesArray = [[NSArray alloc] initWithArray:defsDict[@"families"]];
        NSDictionary *classificationIndexDict = defsDict[@"classificationIndex"];
        
        NSPredicate *familyIDPredicate = [NSPredicate predicateWithFormat:@"familyID IN %@", familySet];
        NSArray *filteredFamiliesArray = [familiesArray filteredArrayUsingPredicate:familyIDPredicate];
        
        for(NSDictionary *familyDict in filteredFamiliesArray){
            NSString *familyName = familyDict[@"familyName"];
            NSString *classificationString = classificationIndexDict[[familyDict[@"classification"] stringValue]];
            NSNumber *threatLevel = familyDict[@"threatLevel"];
            NSString *description = familyDict[@"description"];
            
            NSMutableDictionary *mutFamilyVariantsIndexDict = [NSMutableDictionary dictionary];
            for(NSDictionary *variantItemDict in familyDict[@"variants"]){
                [mutFamilyVariantsIndexDict setValue:variantItemDict[@"variantName"] forKey:[variantItemDict[@"variantID"] stringValue]];
            }
            
            NSDictionary *familyInfoDict = @{@"familyID" : familyDict[@"familyID"], @"familyName" : familyName, @"familyClassification" : classificationString, @"familyThreatLevel" : threatLevel, @"familyDescription" : description, @"familyVariantsIndex" : [mutFamilyVariantsIndexDict copy]};
            
            [mutFamilyInfoArray addObject:familyInfoDict];
        }
    }
    return (NSArray *)[mutFamilyInfoArray copy];
}

#pragma mark code for getting the path for defs and blocklist, updating if necessary

- (void)getPathInfoWithUpdateCheck:(BOOL)shouldCheckForUpdates
{
    //find the time interval since our last definitions update check
    NSDate *lastSMUpdateCheckDate;
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if([defaults objectForKey:@"SMLastCheckTime"] != nil && [[defaults objectForKey:@"SMLastCheckTime"] isKindOfClass:[NSDate class]]){
        lastSMUpdateCheckDate = [defaults objectForKey:@"SMLastCheckTime"];
    }
    else {
        lastSMUpdateCheckDate = [NSDate distantPast];
    }
    
    NSTimeInterval intervalSinceSMUpdateCheck = [[NSDate date] timeIntervalSinceDate:lastSMUpdateCheckDate];
    
    if(!shouldCheckForUpdates || fabs(intervalSinceSMUpdateCheck) < 3600){    //if we're specifically not checking for updates, or it's been less than an hour since we last checked for updates
        //call delegate method with nsdictionary containing the file paths for mddb, lmdb.mgc, and tcbdb
        [self sendPathInfoToDelegate];
    }
    else {
        //get the update version info
        LogController *logController = [LogController sharedInstance];
        [logController logMessageWithType:LogMessageTypeCheckingForUpdates andInfo:nil];
        
        NSDictionary *updateCheckDict = [[NSDictionary alloc] initWithObjectsAndKeys:[NSNumber numberWithInt:ScanStatusCheckingForUpdates], @"status", nil];
        
        [[NSNotificationCenter defaultCenter] postNotificationName:@"MalwareScanStatusUpdatedNotification" object:self userInfo:updateCheckDict];
        
        //new code added 6-13-16 to check network connection status
        self.connectionCheckCount = 0;
        
        [self checkNetworkConnection];
    }
}

- (void)sendPathInfoToDelegate
{
    //should these be NSURL paths instead of strings?
    NSString *definitionsPath = [self definitionsPath];
    NSString *blocklistPath = [self blocklistPath];
    NSString *lmdbPath = [self lmdbPath];
    
    if(definitionsPath != nil && lmdbPath != nil && blocklistPath != nil){
        [delegate didFinishGettingPathInfo:@{@"definitionsPath" : definitionsPath, @"lmdbPath" : lmdbPath, @"blocklistPath" : blocklistPath}];
    }
    else {
        [delegate unableToGetPathInfo];
    }
}

#pragma mark code for checking network connection status before checking for defs updates
- (void)checkNetworkConnection
{
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{    //to do: do we want this to have its own dispatch queue?
        
        [self getNetworkConnectionStatusWithCompletionHandler:^(BOOL networkConnectionAvailable) {
            if(networkConnectionAvailable){
                dispatch_async(dispatch_get_main_queue(), ^{
                //    NSLog(@"connection is available!");
                    UpdateController *updateController = [UpdateController sharedInstance]; //new code added 10-13-14
                    updateController.delegate = self;
                    [updateController getUpdateVersionInfoWithDelegate:self];
                });
            }
            else {
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.connectionCheckCount++;
                    
                    if(self.connectionCheckCount == 1) {
                    //    NSLog(@"no connection detected, trying again in 30 seconds...");  //to do: do we want to log these messages?
                        self->retryNetworkConnectionTimer = [NSTimer scheduledTimerWithTimeInterval:30.0 target:self selector:@selector(checkNetworkConnection) userInfo:nil repeats:NO];
                    }
                    else if(self.connectionCheckCount == 2) {
                    //    NSLog(@"still no connection detected, trying again in 60 seconds...");
                        self->retryNetworkConnectionTimer = [NSTimer scheduledTimerWithTimeInterval:60.0 target:self selector:@selector(checkNetworkConnection) userInfo:nil repeats:NO];
                    }
                    else {
                    //    NSLog(@"failed second reconnect attempt, giving up!");
                        //to do: do we need to invalidate and nil out the timer? on this final failure or on success?
                        UpdateController *updateController = [UpdateController sharedInstance]; //new code added 10-13-14
                        updateController.delegate = self;
                        [updateController getUpdateVersionInfoWithDelegate:self];
                    }
                });
            }
        }];
    });
}

- (void)getNetworkConnectionStatusWithCompletionHandler:(void (^)(BOOL networkConnectionAvailable))completionHandler
{
    BOOL returnValue = NO;
    
    SCNetworkReachabilityRef reachabilityRef = SCNetworkReachabilityCreateWithName(NULL, [@"dl.Hawksnest Softrware LLC.com" UTF8String]);
    
    if (reachabilityRef != NULL)
    {
        SCNetworkReachabilityFlags flags = 0;
        
        if(SCNetworkReachabilityGetFlags(reachabilityRef, &flags))
        {
            BOOL isReachable = ((flags & kSCNetworkReachabilityFlagsReachable) != 0);
            BOOL connectionRequired = ((flags & kSCNetworkReachabilityFlagsConnectionRequired) != 0);
            returnValue = (isReachable && !connectionRequired) ? YES : NO;
        }
        
        CFRelease(reachabilityRef);
    }
    
    completionHandler(returnValue);
}

#pragma mark UpdateController protocol methods
- (void)didFinishLoadingUpdateVersionInfo:(NSDictionary *)updateInfo
{
    //get the version # info for malware definitions and tracking cookie blocklist (fall back to default locations if need be)
    if(updateInfo != nil){
        //compare version numbers, then update either malware defs or blocklist or both if need be (third option is combo .zip file on server)
        BOOL shouldUpdateDefs = NO;
        BOOL shouldUpdateBlocklist = NO;
        
        NSString *localDefsVersion = [self definitionsVersion];
        
        if(localDefsVersion == nil || [localDefsVersion compare:[updateInfo objectForKey:@"mddb"] options:NSNumericSearch] == NSOrderedAscending){
            shouldUpdateDefs = YES; //an update is available or we couldn't get a version for the local malware definitions – we'll want to download the update
        }
        
        NSString *localBlocklistVersion = [self blocklistVersion];
        
        if(localBlocklistVersion == nil || [localBlocklistVersion compare:[updateInfo objectForKey:@"tcbdb"] options:NSNumericSearch] == NSOrderedAscending){
            shouldUpdateBlocklist = YES;    //an update is available or we couldn't get a version for the local tracking cookie blocklist – we'll want to download the update
        }
        
        BOOL needsEngineUpdate = NO;
        
        /// DLA for NetworkSecurity functionality
        // NSString *engineVersion = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleVersion"];
        NSString *engineVersion = @"3";
        
      //  if(engineVersion == nil || [engineVersion compare:[updateInfo objectForKey:@"minimumEngineVersion"] options:NSNumericSearch] == NSOrderedAscending){
        if(engineVersion == nil || [[SMVersionComparator defaultComparator] compareVersion:engineVersion toVersion:[updateInfo objectForKey:@"minimumEngineVersion"]] == NSOrderedAscending){
            needsEngineUpdate = YES;    //the minimum engine version requirement is higher than what we're running here
        }
        
        if(!needsEngineUpdate){ //we'll want the user to be able to check for definitions updates again as soon as they install the updated version of MacScan
            //set the current date in user defaults for the last update check time
            NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
            [defaults setObject:[NSDate date] forKey:@"SMLastCheckTime"];
            [defaults removeObjectForKey:@"SMUpdateCheckFailureCount"]; //remove our flag for the number of failed update checks
        }
        
        if(shouldUpdateDefs || shouldUpdateBlocklist){
            if(needsEngineUpdate){
                LogController *logController = [LogController sharedInstance];
                [logController logErrorWithType:LogErrorTypeUpdateControllerUpdateFailure andInfo:@{@"errorExtraInfo" : @"Minimum engine version requirement not met"}];
                
                //the updated defs require a newer version of MacScan, so ask the user if they want to update MacScan or run a scan with out-of-date defs
                NSString *engineRequirementTitleString = [NSString stringWithFormat:@"New %@%@%@ are available that are not compatible with your version of MacScan.", shouldUpdateDefs ? @"malware definitions" : @"", (shouldUpdateDefs && shouldUpdateBlocklist) ? @" and " : @"", shouldUpdateBlocklist ? @"tracking cookie blocklist additions" : @""];
                
                NSString *engineRequirementMessageString = [NSString stringWithFormat:@"Would you like to cancel the scan and update MacScan, or continue running the scan with out-of-date %@%@%@?", shouldUpdateDefs ? @"malware definitions" : @"", (shouldUpdateDefs && shouldUpdateBlocklist) ? @" and " : @"", shouldUpdateBlocklist ? @"tracking cookie blocklist content" : @""];
                
                NSInteger engineRequirementDialogResult = NSRunAlertPanel(engineRequirementTitleString, @"%@", engineRequirementMessageString, @"Update MacScan", @"Continue Scan", nil);
                if (engineRequirementDialogResult == NSAlertDefaultReturn) {
                    LogController *logController = [LogController sharedInstance];
                    [logController logMessageWithType:LogMessageTypeCanceledScan andInfo:nil];
                    [delegate unableToMeetVersionRequirement];
                }
                else {
                    //continue scan with out-of-date definitions
                    [self sendPathInfoToDelegate];
                }
            }
            else {
                //the malware definitions and tracking cookie blocklist updates don't require a newer version of MacScan, so go ahead and download them
                NSDictionary *updateDownloadDict = [[NSDictionary alloc] initWithObjectsAndKeys:[NSNumber numberWithInt:ScanStatusDownloadingUpdates], @"status", nil];
                
                [[NSNotificationCenter defaultCenter] postNotificationName:@"MalwareScanStatusUpdatedNotification" object:self userInfo:updateDownloadDict];
                
                //    UpdateController *updateController = [UpdateController sharedUpdateController];   //old code disabled 10-13-14
                UpdateController *updateController = [UpdateController sharedInstance]; //new code added 10-13-14
                updateController.delegate = self;
                [updateController downloadDefinitionsUpdate:shouldUpdateDefs andBlocklistUpdate:shouldUpdateBlocklist withDelegate:self];
            }
        }
        else {
            //malware definitions and tracking cookie blocklist are up-to-date
            [self sendPathInfoToDelegate];
        }
    }
}

- (void)unableToLoadUpdateVersionInfo
{
    //increment the update check failure count in user defaults
    NSUInteger updateCheckFailureCount = 1; //set the update check failure count to 1 initially, in case the flag doesn't exist in user defaults
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if([defaults objectForKey:@"SMUpdateCheckFailureCount"] != nil && [[defaults objectForKey:@"SMUpdateCheckFailureCount"] isKindOfClass:[NSNumber class]]){
        updateCheckFailureCount = [[defaults objectForKey:@"SMUpdateCheckFailureCount"] unsignedLongValue];
        if(updateCheckFailureCount < 1){
            updateCheckFailureCount = 1;
        }
        else {
            updateCheckFailureCount++;
        }
    }
    
    [defaults setObject:[NSNumber numberWithUnsignedLong:updateCheckFailureCount] forKey:@"SMUpdateCheckFailureCount"];
    
    [self sendPathInfoToDelegate];  //if we can't get the update version info, just fall back to the local copies of the malware definition and tracking cookie blocklist files
}

- (void)didFinishDownloadingUpdate
{
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    [defaults removeObjectForKey:@"SMUpdateDownloadFailureCount"]; //remove our flag for the number of failed update downloads
    
    [self sendPathInfoToDelegate];  //the update should have placed the files in the correct location, so just get them and send to the delegate
}

- (void)unableToDownloadUpdate
{
    //increment the update download failure count in user defaults
    NSUInteger updateDownloadFailureCount = 1; //set the update download failure count to 1 initially, in case the flag doesn't exist in user defaults
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if([defaults objectForKey:@"SMUpdateDownloadFailureCount"] != nil && [[defaults objectForKey:@"SMUpdateDownloadFailureCount"] isKindOfClass:[NSNumber class]]){
        updateDownloadFailureCount = [[defaults objectForKey:@"SMUpdateDownloadFailureCount"] unsignedLongValue];
        if(updateDownloadFailureCount < 1){
            updateDownloadFailureCount = 1;
        }
        else {
            updateDownloadFailureCount++;
        }
    }
    
    [defaults setObject:[NSNumber numberWithUnsignedLong:updateDownloadFailureCount] forKey:@"SMUpdateDownloadFailureCount"];
    
    [self sendPathInfoToDelegate];  //if we can't download the update, just fall back to the local copies of the malware definition and tracking cookie blocklist files
}

#pragma mark - decryption code

- (NSData *)parseContentWithData:(NSData *)inputData
{
    NSString *kString = @"D9757FE4C28A4A7358CE2030252301C0";
    
    CFMutableDictionaryRef parameters = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    
    CFDictionarySetValue(parameters, kSecAttrKeyType, kSecAttrKeyTypeAES);
    
    CFErrorRef error = NULL;
    CFDataRef cfdataParseK = NULL;
    
    NSData *            kData;
    
    kData = [QHex dataWithHexString:[@"D9757FE4C28A4A7358CE2030252301C0" stringByReplacingOccurrencesOfString:kString withString:[self inputParams]]]; //DCEDEEE7EF8E4EB60A964391F1F9A5B6 –– md5 of SMMS3Def1nI7i0N$ in plain text file
    assert(kData != nil);
    
    cfdataParseK = CFDataCreate(kCFAllocatorDefault, [kData bytes], [kData length]);
    
    SecKeyRef parseK;
    
    parseK = SecKeyCreateFromData(parameters, cfdataParseK, &error);
    
    if(error){
        LogController *logController = [LogController sharedInstance];
        [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"SecKeyCreateFromData = %@", (__bridge NSError *)error]}];
        return nil;
    }
    
    SecTransformRef dParse = NULL;
    
    dParse = SecDecryptTransformCreate(parseK, &error);
    
    if(error){
        LogController *logController = [LogController sharedInstance];
        [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"SecDecryptTransformCreate = %@", (__bridge NSError *)error]}];
        return nil;
    }
    
    SecTransformSetAttribute(dParse, kSecPaddingKey, kSecPaddingPKCS7Key, &error);
    
    if(error){
        LogController *logController = [LogController sharedInstance];
        [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"SecTransformSetAttribute padding = %@", (__bridge NSError *)error]}];
        return nil;
    }
    
    SecTransformSetAttribute(dParse, kSecEncryptionMode, kSecModeCBCKey, &error);
    
    if(error){
        LogController *logController = [LogController sharedInstance];
        [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"SecTransformSetAttribute mode = %@", (__bridge NSError *)error]}];
        return nil;
    }
    
    CFDataRef parsedContent = NULL;
    
    SecTransformSetAttribute(dParse, kSecTransformInputAttributeName, (__bridge CFDataRef)inputData, &error);
    
    if(error){
        LogController *logController = [LogController sharedInstance];
        [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"SecTransformSetAttribute input = %@", (__bridge NSError *)error]}];
        return nil;
    }
    
    parsedContent = SecTransformExecute(dParse, &error);
    
    if(error){
        LogController *logController = [LogController sharedInstance];
        [logController logErrorWithType:LogErrorTypeDefinitionsControllerMDDBLoadFailure andInfo:@{@"errorExtraInfo" : [NSString stringWithFormat:@"SecTransformExecute = %@", (__bridge NSError *)error]}];
        return nil;
    }
    
    return (__bridge NSData *)parsedContent;
}

- (NSString *)inputParams
{
    //key string obfuscation code
    
    /*
     Changed the variable positions for each string to the following
     
     From random.org/lists:
     
     There were 12 items in your list. Here they are in random order:
     1.     12
     2.     6
     3.     4
     4.     2
     5.     7
     6.     1
     7.     10
     8.     9
     9.     3
     10.    8
     11.	11
     12.	5
     
     */
    
    NSString *str12 = @"B6";
    NSString *str6 = @"A1C9";   //unused, not real value
    NSString *str4 = @"E7D";  //unused, not real value
    NSString *str2 = @"C";
    NSString *str7 = @"E4EB60";
    NSString *str1 = @"D";
    NSString *str10 = @"030F";  //unused, not real value
    NSString *str9 = @"8008";   //unused, not real value
    NSString *str3 = @"E";
    NSString *str8 = @"A96";
    NSString *str11 = @"A5";
    NSString *str5 = @"e";  //uppercase this string
    
    NSString *prefixParamString = [@"f1f9" uppercaseString];  //  F1F9, change str10 to something random
    
    prefixParamString = [prefixParamString stringByAppendingString:str11];  //  A5
    
    prefixParamString = [prefixParamString lowercaseString];
    
    prefixParamString = [prefixParamString stringByAppendingString:str12];  //  B6
    
    prefixParamString = [prefixParamString uppercaseString];
    
    NSString *inputString = @"F";
    
    NSString *inputParamString = [str10 stringByAppendingString:str6];    //not real value, replaced later
    
    NSMutableString *mutParamString = [NSMutableString string];
    
    [mutParamString appendString:str3];   //  E
    
    [mutParamString appendString:str1];   //  D
    
    for(int i = 0; i < 3; i++){
        [mutParamString appendString:str3];   //  EEE
    }
    
    [mutParamString appendString:[[NSNumber numberWithInt:7] stringValue]];   //  7   //store as nsnumber literal instead?
    
    [mutParamString appendString:[str5 uppercaseString]];     //  E
    
    [mutParamString appendString:@"F8"];  //  F8, we won't use str6 (or better yet, change str6 to something else)
    
    [mutParamString appendString:[str7 uppercaseString]]; //  E4EB60, we'll uppercase it here even though we don't need to
    
    [mutParamString appendString:str8];   //  A96
    
    [mutParamString appendString:[[NSNumber numberWithInt:[@"4391" intValue]] stringValue]];  //  4391, change str9 to something random
    
    [mutParamString appendString:prefixParamString];
    
    inputParamString = [[self finalParamString:inputString forPrefix:str2 andSuffix:str9] stringByAppendingString:[NSString stringWithString:mutParamString]];
    
    inputParamString = [inputParamString stringByReplacingOccurrencesOfString:str4 withString:@"83F4"];
    
    return inputParamString;
}

- (NSString *)finalParamString:(NSString *)inputPString forPrefix:(NSString *)prefixString andSuffix:(NSString *)suffixString
{
    NSString *pString = @"D";
    
    NSString *finalParamString = [pString stringByAppendingString:prefixString];    //  C
    
    return finalParamString;
}

- (NSData *)decodedDataWithData:(NSData *)inputData
{
    SecTransformRef transform = SecDecodeTransformCreate(kSecBase64Encoding, NULL);
    NSData *decodedData = nil;
    if (SecTransformSetAttribute(transform, kSecTransformInputAttributeName, (__bridge CFDataRef)inputData, NULL)){
        decodedData = (NSData *)CFBridgingRelease(SecTransformExecute(transform, NULL));
    }
    CFRelease(transform);
    
    return decodedData;
}

@end
