package com.example.leakanalyzer;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.ui.Model;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import com.opencsv.*;

@Controller
public class UploadController {

    AnalyzerService analyzer = new AnalyzerService();

    @GetMapping("/")
    public String home(){
        return "upload";
    }

    @PostMapping("/analyze")
    public String analyze(@RequestParam("file") MultipartFile file, Model model) throws Exception {
        if(file==null || file.isEmpty()){
            model.addAttribute("error", "Please upload a CSV (id,text,created_at,visibility).");
            return "upload";
        }
        List<Finding> findings = new ArrayList<>();
        try(InputStream is = file.getInputStream();
            InputStreamReader isr = new InputStreamReader(is, StandardCharsets.UTF_8);
            CSVReader reader = new CSVReader(isr)){
            List<String[]> rows = reader.readAll();
            if(rows.isEmpty()){
                model.addAttribute("error","Empty CSV");
                return "upload";
            }
            String[] header = rows.get(0);
            Map<String,Integer> idx = new HashMap<>();
            for(int i=0;i<header.length;i++){
                idx.put(header[i].trim().toLowerCase(), i);
            }
            if(!idx.containsKey("id") || !idx.containsKey("text") || !idx.containsKey("created_at") || !idx.containsKey("visibility")){
                model.addAttribute("error","Missing columns. Need: id, text, created_at, visibility");
                return "upload";
            }
            for(int r=1;r<rows.size();r++){
                String[] row = rows.get(r);
                String id = safe(row, idx.get("id"));
                String text = safe(row, idx.get("text"));
                String created = safe(row, idx.get("created_at"));
                String vis = safe(row, idx.get("visibility"));

                List<AnalyzerService.Entity> ents = analyzer.detect(text);
                double score = analyzer.score(ents, vis, text, created);
                String red = analyzer.redact(text, ents);

                Finding f = new Finding();
                f.id = id; f.createdAt = created; f.visibility = vis; f.score = score;
                f.entities = joinTypes(ents); f.redacted = red;
                findings.add(f);
            }
        }
        findings.sort((a,b)-> Double.compare(b.score, a.score));
        model.addAttribute("findings", findings);
        return "results";
    }

    private String safe(String[] row, int idx){
        if(idx<0 || idx>=row.length) return "";
        return row[idx]==null? "": row[idx];
    }
    private String joinTypes(List<AnalyzerService.Entity> ents){
        if(ents.isEmpty()) return "-";
        Set<String> set = new TreeSet<>();
        for(AnalyzerService.Entity e: ents) set.add(e.type);
        return String.join(", ", set);
    }
}
