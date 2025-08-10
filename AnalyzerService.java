package com.example.leakanalyzer;

import java.time.*;
import java.time.format.DateTimeParseException;
import java.util.*;
import java.util.regex.*;
import com.google.i18n.phonenumbers.*;
import com.google.i18n.phonenumbers.NumberParseException;

public class AnalyzerService {

    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}");
    private static final Pattern URL = Pattern.compile("\\bhttps?://[^\\s]+");
    private static final Pattern IP = Pattern.compile("\\b(?:(?:2[0-5]{2}|1?\\d?\\d)\\.){3}(?:2[0-5]{2}|1?\\d?\\d)\\b");
    private static final Pattern DATE = Pattern.compile("\\b(\\d{1,2}[/-]\\d{1,2}[/-]\\d{2,4}|\\d{4}-\\d{1,2}-\\d{1,2})\\b");
    private static final Pattern COOR = Pattern.compile("\\b-?\\d{1,2}\\.\\d+\\s*,\\s*-?\\d{1,3}\\.\\d+\\b");
    private static final Pattern USERNAME = Pattern.compile("(?<!\\w)@[A-Za-z0-9_\\.]{2,30}");
    private static final Pattern HASHTAG = Pattern.compile("(?<!\\w)#[\\w]{2,50}");
    private static final Pattern CC_CAND = Pattern.compile("\\b(?:\\d[ -]*?){13,19}\\b");
    private static final Pattern SENSITIVE = Pattern.compile("\\b(otp|password|passwd|cvv|pin|bank|account number|a/c|ifsc|dob)\\b", Pattern.CASE_INSENSITIVE);

    public static class Entity {
        public String type;
        public int start;
        public int end;
        public String value;
        public Entity(String t, int s, int e, String v){ type=t; start=s; end=e; value=v; }
    }

    public List<Entity> detect(String text){
        List<Entity> res = new ArrayList<>();
        if(text == null) return res;
        addAll(res, EMAIL.matcher(text), "EMAIL");
        addAll(res, URL.matcher(text), "URL");
        addAll(res, IP.matcher(text), "IP_ADDRESS");
        addAll(res, DATE.matcher(text), "DATE");
        addAll(res, COOR.matcher(text), "LOCATION_COORDS");
        addAll(res, USERNAME.matcher(text), "USERNAME");
        addAll(res, HASHTAG.matcher(text), "HASHTAG");

        // Phones (IN) via libphonenumber
        try{
            PhoneNumberUtil util = PhoneNumberUtil.getInstance();
            Iterable<PhoneNumberMatch> matches = util.findNumbers(text, "IN");
            for(PhoneNumberMatch m: matches){
                res.add(new Entity("PHONE_NUMBER", m.start(), m.end(), text.substring(m.start(), m.end())));
            }
        }catch(Exception e){}

        // Credit card via Luhn
        Matcher cc = CC_CAND.matcher(text);
        while(cc.find()){
            String cand = cc.group();
            if(luhn(cand)) res.add(new Entity("CREDIT_CARD", cc.start(), cc.end(), cand));
        }

        // merge overlaps by priority
        Map<String,Integer> pr = new HashMap<>();
        pr.put("CREDIT_CARD",10); pr.put("PHONE_NUMBER",9); pr.put("EMAIL",8); pr.put("IP_ADDRESS",7);
        pr.put("LOCATION_COORDS",6); pr.put("URL",5); pr.put("DATE",4); pr.put("USERNAME",3); pr.put("HASHTAG",2);
        res.sort(Comparator.<Entity>comparingInt(e->e.start).thenComparing((a,b)->Integer.compare(pr.getOrDefault(b.type,1), pr.getOrDefault(a.type,1))));
        List<Entity> merged = new ArrayList<>();
        for(Entity e: res){
            if(merged.isEmpty() || e.start >= merged.get(merged.size()-1).end){
                merged.add(e);
            }
        }
        return merged;
    }

    private void addAll(List<Entity> res, Matcher m, String type){
        while(m.find()){
            res.add(new Entity(type, m.start(), m.end(), m.group()));
        }
    }

    private boolean luhn(String num){
        String digits = num.replaceAll("\\D", "");
        if(digits.length() < 13 || digits.length() > 19) return false;
        int s=0; boolean odd=true;
        for(int i=digits.length()-1;i>=0;i--){
            int d = digits.charAt(i)-'0';
            if(odd) s+=d;
            else { int d2=d*2; s+= (d2>9? d2-9: d2); }
            odd=!odd;
        }
        return s%10==0;
    }

    private int severity(String t){
        switch(t){
            case "CREDIT_CARD": return 5;
            case "PHONE_NUMBER": return 5;
            case "EMAIL": return 4;
            case "IP_ADDRESS": return 3;
            case "LOCATION_COORDS": return 3;
            case "URL": return 2;
            case "DATE": return 2;
            case "USERNAME": return 1;
            case "HASHTAG": return 1;
            default: return 1;
        }
    }

    private int visScore(String v){
        String vv = v==null? "": v.toLowerCase().trim();
        if(vv.equals("public") || vv.equals("everyone")) return 4;
        if(vv.equals("followers") || vv.equals("followers-only")) return 3;
        if(vv.equals("friends") || vv.equals("circle")) return 2;
        return 1; // private
    }

    private double recencyFactor(String createdAt){
        if(createdAt==null) return 1.0;
        try{
            LocalDate d;
            try {
                d = LocalDate.parse(createdAt);
            } catch(Exception e){
                // try flexible
                d = LocalDate.parse(createdAt.replace('/','-'));
            }
            long days = Duration.between(d.atStartOfDay(), LocalDate.now().atStartOfDay()).toDays();
            return days<=180 ? 1.2 : 1.0;
        }catch(Exception e){
            return 1.0;
        }
    }

    public double score(List<Entity> ents, String visibility, String text, String createdAt){
        int sev = 0;
        for(Entity e: ents) sev += severity(e.type);
        int vis = visScore(visibility);
        double r = recencyFactor(createdAt);
        int bonus = SENSITIVE.matcher(text==null?"":text).find()? 5: 0;
        double raw = sev * vis * r + bonus;
        return Math.min(100.0, Math.round(raw*100.0)/100.0);
    }

    public String redact(String text, List<Entity> ents){
        if(text==null || ents.isEmpty()) return text;
        StringBuilder sb = new StringBuilder();
        int last = 0;
        ents.sort(Comparator.comparingInt(e->e.start));
        for(Entity e: ents){
            sb.append(text, last, e.start);
            sb.append("[REDACTED:").append(e.type).append("]");
            last = e.end;
        }
        sb.append(text.substring(last));
        return sb.toString();
    }
}
