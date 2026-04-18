//  NetworkSecurityConstants.h
//  NetworkSecurityApp
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#ifndef NSConstants
#define NSConstants

#define NSAuthenticationRule "com.NetworkSecurity.hosts"
#define NSHostFileLocation "/private/etc/hosts"
#define NSAuthorizedFile "sys.openfile.readwrite./private/etc/hosts"
#define NSAuthenticationRuleComment "NetworkSecurity.app /etc/hosts edit rule, will be reset if changed!"
#define NSHostEntryDataType @"com.NetworkSecurity.NetworkSecurityHostEntry"
#define NSHostDefaultsKey @"NetworkSecurity_HOSTS_DEFAULTS_KEY"

#endif
