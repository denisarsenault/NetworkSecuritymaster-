%{
    //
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
    //
    //    contact maintainer at darsenault@Hawksnest Softrware LLC.com

    #include <string.h>
    #include <stdlib.h>
    #include <stdio.h>
    #include "hosts.h"
    #include "hostsparser.h"
    
    #ifndef YYSTYPE
    #define YYSTYPE NetworkSecurity_YYSTYPE
    #define YYSTYPE_IS_TRIVIAL 1
    #define yystype YYSTYPE
    #define YYSTYPE_IS_DECLARED 1
    typedef union YYSTYPE
    {
        NetworkSecurity_CHostEntry * hostentry;
        char * string;
    } YYSTYPE;
    #endif

    /// Predeclare bison functions
    
    void NetworkSecurityerror (void * scanner, char const * error);
    
    /// Predeclare lex functions.
    
    FILE *NetworkSecurityget_in  (void * scanner);
    void NetworkSecurityset_in (FILE *  in_str , void * scanner);
    YYSTYPE * NetworkSecurityget_lval (void * scanner );

    // callback for parser results.
    void (*NetworkSecurity_callback)(NetworkSecurity_CHostEntry *) = NULL;
    // callback for parser errors.
    void (*NetworkSecurity_error_callback)(NetworkSecurity_CHostEntryError *) = NULL;
    
    void NetworkSecurityparsefile(char * filename, void (*callback)(NetworkSecurity_CHostEntry *), void (*error_handler)(NetworkSecurity_CHostEntryError *) ) {
        void * scanner;
        NetworkSecurity_callback = callback;
        NetworkSecurity_error_callback = error_handler;
        
        NetworkSecuritylex_init (&scanner);
        FILE *file_handle = fopen(filename, "r");
        NetworkSecurityset_in(file_handle, scanner);
        NetworkSecurityparse(scanner);
        NetworkSecuritylex_destroy(scanner);
    }
%}

%define api.pure
%define parse.error verbose
%name-prefix="NetworkSecurity"

%expect 2
%token COMMENT ADDRESS HOSTNAME NEWLINE
%token END 0

%union {
    NetworkSecurity_CHostEntry * hostentry;
    char * string;
}

%type <string> ADDRESS COMMENT HOSTNAME
%type <hostentry> hostnames
%type <hostentry> rule

%destructor { free($$); } ADDRESS COMMENT HOSTNAME
%destructor { NetworkSecurity_chostentry_destroy($$);} hostnames rule

%parse-param {void *scanner}
%lex-param {yyscan_t *scanner}

%%

    input:
    | input line
;

hostnames: HOSTNAME { $$ = NetworkSecurity_chostentry_create(NULL, $1, NULL); }
    | hostnames HOSTNAME { $$ = NetworkSecurity_chostentry_add_hostname($1, $2); }
;

line: rule NEWLINE { NetworkSecurity_callback($1); }
    | rule { NetworkSecurity_callback($1);}
    | NEWLINE { NetworkSecurity_callback(NetworkSecurity_chostentry_create(NULL, NULL, NULL)); }
    | error NEWLINE {yyerrok;}
;

rule: ADDRESS hostnames COMMENT { $2->address = $1; $2->comment = $3; $$ = $2;}
    | ADDRESS hostnames { $2->address = $1; $$ = $2;}
    | COMMENT { $$ = NetworkSecurity_chostentry_create(NULL, NULL, $1);}
;

%%

    
/// Error parsing host file

void NetworkSecurityerror (void * scanner, char const * error) {
    YYSTYPE * lval = NetworkSecurityget_lval(scanner);

    if (NetworkSecurity_error_callback != NULL) {
        NetworkSecurity_CHostEntryError error_obj;
        
        error_obj.linenumber = NetworkSecurityget_lineno(scanner);
        error_obj.error = strdup(error);
        error_obj.token = strdup(lval->string);
        
        NetworkSecurity_error_callback(&error_obj);
        
        free(error_obj.error);
        free(error_obj.token);

    } else {
        printf("Error parsing /etc/hosts line:%i %s\n%s\n", NetworkSecurityget_lineno(scanner), lval->string, error);
    }
}
