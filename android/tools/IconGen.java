import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.GeneralPath;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.io.File;
import javax.imageio.ImageIO;

/**
 * Draws the launcher icon (an opening gate) and writes res/mipmap-* /ic_launcher.png.
 * Usage (from C:\dev\work\esp32opener):  java tools/IconGen.java res
 * Everything is drawn on a 1024x1024 canvas and scaled down.
 */
public class IconGen {

    static final int S = 1024;

    public static void main(String[] args) throws Exception {
        String resDir = args.length > 0 ? args[0] : "res";
        BufferedImage big = draw();
        String[] dirs = {"mipmap-mdpi", "mipmap-hdpi", "mipmap-xhdpi", "mipmap-xxhdpi", "mipmap-xxxhdpi"};
        int[] sizes = {48, 72, 96, 144, 192};
        for (int i = 0; i < dirs.length; i++) {
            File d = new File(resDir, dirs[i]);
            d.mkdirs();
            ImageIO.write(scale(big, sizes[i]), "png", new File(d, "ic_launcher.png"));
        }
        System.out.println("icons written to " + resDir);
    }

    /** Progressive halving for a smooth downscale. */
    static BufferedImage scale(BufferedImage src, int size) {
        BufferedImage cur = src;
        int w = src.getWidth();
        while (w / 2 >= size) {
            w /= 2;
            cur = resize(cur, w);
        }
        if (w != size) cur = resize(cur, size);
        return cur;
    }

    static BufferedImage resize(BufferedImage src, int size) {
        BufferedImage out = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = out.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
        g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
        g.drawImage(src, 0, 0, size, size, null);
        g.dispose();
        return out;
    }

    static BufferedImage draw() {
        BufferedImage img = new BufferedImage(S, S, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);

        // rounded-square background
        int m = 40;
        g.setColor(new Color(0x1E88E5));
        g.fill(new RoundRectangle2D.Float(m, m, S - 2 * m, S - 2 * m, 220, 220));

        // ground / driveway
        g.setColor(new Color(0x1565C0));
        GeneralPath road = new GeneralPath();
        road.moveTo(400, 760); road.lineTo(624, 760); road.lineTo(760, S - m - 2); road.lineTo(264, S - m - 2); road.closePath();
        g.fill(road);

        Color white = Color.WHITE;
        Color leaf = new Color(0xFFC107);   // amber leaves
        Color leafDark = new Color(0xE0A000);

        // posts
        int postW = 70, postTop = 250, postBot = 800;
        int lpX = 150, rpX = S - 150 - postW;
        g.setColor(white);
        g.fill(new RoundRectangle2D.Float(lpX, postTop, postW, postBot - postTop, 24, 24));
        g.fill(new RoundRectangle2D.Float(rpX, postTop, postW, postBot - postTop, 24, 24));
        // post caps
        g.fill(new RoundRectangle2D.Float(lpX - 18, postTop - 40, postW + 36, 56, 20, 20));
        g.fill(new RoundRectangle2D.Float(rpX - 18, postTop - 40, postW + 36, 56, 20, 20));

        // leaves swung open toward the viewer: hinge edge at the post, free edge nearer (taller, lower)
        int hingeTop = 330, hingeBot = 740;
        int lHinge = lpX + postW, rHinge = rpX;
        int freeDx = 185;                    // projected width of a leaf (gap stays in the middle)
        int freeTop = 280, freeBot = 830;    // free edge is closer -> appears taller
        drawLeaf(g, lHinge, lHinge + freeDx, hingeTop, hingeBot, freeTop, freeBot, leaf, leafDark, white);
        drawLeaf(g, rHinge, rHinge - freeDx, hingeTop, hingeBot, freeTop, freeBot, leaf, leafDark, white);

        // swing arrows above the gap: the leaves are opening outward
        g.setColor(white);
        g.setStroke(new BasicStroke(30, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        drawArrow(g, 470, 190, 330, 190);
        drawArrow(g, 554, 190, 694, 190);

        g.dispose();
        return img;
    }

    static void drawArrow(Graphics2D g, int x1, int y1, int x2, int y2) {
        g.draw(new java.awt.geom.Line2D.Float(x1, y1, x2, y2));
        int dir = x2 < x1 ? 1 : -1;
        GeneralPath h = new GeneralPath();
        h.moveTo(x2 + dir * 55, y2 - 45); h.lineTo(x2, y2); h.lineTo(x2 + dir * 55, y2 + 45);
        g.draw(h);
    }

    /** One leaf as a trapezoid with a frame and vertical bars. xh = hinge x, xf = free-edge x. */
    static void drawLeaf(Graphics2D g, int xh, int xf, int ht, int hb, int ft, int fb,
                         Color fill, Color dark, Color bar) {
        GeneralPath p = new GeneralPath();
        p.moveTo(xh, ht); p.lineTo(xf, ft); p.lineTo(xf, fb); p.lineTo(xh, hb); p.closePath();
        g.setColor(fill);
        g.fill(p);
        // bars: interpolate between hinge and free edge
        g.setColor(dark);
        int bars = 2;
        for (int i = 1; i <= bars; i++) {
            double t = i / (double) (bars + 1);
            float x = (float) (xh + (xf - xh) * t);
            float yt = (float) (ht + (ft - ht) * t), yb = (float) (hb + (fb - hb) * t);
            g.setStroke(new BasicStroke((float) (34 + 12 * t), BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER));
            g.draw(new java.awt.geom.Line2D.Float(x, yt + 30, x, yb - 30));
        }
        // middle rail
        g.setStroke(new BasicStroke(26, BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER));
        g.draw(new java.awt.geom.Line2D.Float(xh, (ht + hb) / 2f, xf, (ft + fb) / 2f));
        // outline frame
        g.setColor(bar);
        g.setStroke(new BasicStroke(30, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        g.draw(p);
    }
}
