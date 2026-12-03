#ifndef AQ_CLOUDTABS_STATE_H
#define AQ_CLOUDTABS_STATE_H
#ifndef AQ_CLOUDTABS_STATE_DIRECTORY
#define AQ_CLOUDTABS_STATE_DIRECTORY ([NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/AquaTransport/CloudTabs"])
#endif
static NSString *AQCloudTabsStateDirectory(void) {return AQ_CLOUDTABS_STATE_DIRECTORY;}
static inline NSString *AQCloudTabsLocalAccount(NSDictionary *session) {
    if(![session isKindOfClass:[NSDictionary class]])return nil;
    id value=[session objectForKey:@"localAccountDSID"];
    if(!value)value=[session objectForKey:@"dsid"];
    return [value isKindOfClass:[NSString class]] && [value length]?(NSString *)value:nil;
}
#endif
