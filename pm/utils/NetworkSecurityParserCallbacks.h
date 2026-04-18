//  NetworkSecurityParserCallbacks.h
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#import "c/parser/hosts.h"

void NetworkSecurityonHostEntryFound(NetworkSecurity_CHostEntry * entry);
void NetworkSecurityonHostsParseError(NetworkSecurity_CHostEntryError * error);
