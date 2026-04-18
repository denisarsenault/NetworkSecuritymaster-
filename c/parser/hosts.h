//  Network Security, a system preference pane to manage your hosts file.
//  NetworkSecurityApp
//
//  Created by Denis Arsenault on 5/25/23.
//  Copyright © 2026 Hawksnest Softrware LLC, Inc. All rights reserved.
//

#ifndef HOSTS_H
#define HOSTS_H

/// Host entry

typedef struct {
    char * address;
    char * hostnames;
    char * comment;
} NetworkSecurity_CHostEntry;

NetworkSecurity_CHostEntry * NetworkSecurity_chostentry_create(char * address, char * hostnames, char * comment);
NetworkSecurity_CHostEntry * NetworkSecurity_chostentry_add_hostname(NetworkSecurity_CHostEntry *host_entry, char * hostname);
void NetworkSecurity_chostentry_destroy(NetworkSecurity_CHostEntry * host_entry);

/// Host entry parse errors

typedef struct {
    int linenumber;
    char * error;
    char * token;
} NetworkSecurity_CHostEntryError;

/// Validation

int NetworkSecurity_is_ip_address(const char * alledged_ip);
int NetworkSecurity_is_hostname(const char * alledged_hostname);

#endif
