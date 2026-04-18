//    This program is free software: you can redistribute it and/or modify
//    it under the terms of the GNU General Public License as published by
//    the Free Software Foundation, either version 3 of the License, or
//    (at your option) any later version.
//
//    This program is distributed in the hope that it will be useful,
//    but WITHOUT ANY WARRANTY; without even the implied warranty of
//    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//    GNU General Public License for more details.
//
//    You should have received a copy of the GNU General Public License
//    along with this program.  If not, see <http://www.gnu.org/licenses/>.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hosts.h"

void print_chost_entry(NetworkSecurity_CHostEntry * entry) {
    printf("CHostentry by print_chost_entry callback:  %s\t%s\t%s\n", entry->address, entry->hostnames, entry->comment);
    NetworkSecurity_chostentry_destroy(entry);
}

int main(void){
    NetworkSecurity_CHostEntry * a = NetworkSecurity_chostentry_create(NULL, NULL, NULL);
    NetworkSecurity_chostentry_add_hostname(a, "lamo");
    printf("woot %s", a->hostnames);
    NetworkSecurity_chostentry_add_hostname(a, " more!!");
    printf("woot %s\n", a->hostnames);
    NetworkSecurity_chostentry_destroy(a);
    NetworkSecurityparsefile("/etc/hosts", print_chost_entry, NULL);
    printf("Het is een ip %d\n", NetworkSecurity_is_ip_address("127.0.0.1"));
    printf("Het is geen ip %d\n", NetworkSecurity_is_ip_address("127.0.0.1kaka"));
    printf("Het is geen ip %d\n", NetworkSecurity_is_ip_address("ben je sukkel"));
    return 0;
}
